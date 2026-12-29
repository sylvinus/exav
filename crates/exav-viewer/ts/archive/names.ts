import { HIDDEN_CLASS } from "../core/hidden.generated.js";

const UNSAFE = new RegExp(`[${HIDDEN_CLASS}<>:"|?*]`, "gu");

/**
 * A member's name, made safe to offer as a download name. The archive wrote
 * it: it can hold a path, `..`, control characters or characters a file
 * system refuses. Only its last component is kept.
 */
export function safeFileName(name: string, fallback = "file"): string {
  const base = name.split(/[/\\]/).pop() ?? "";
  const cleaned = base
    // What a name may not show (`HIDDEN_CLASS`: controls, separators, the
    // bidirectional characters), and what Windows refuses in a name.
    .replace(UNSAFE, "_")
    .replace(/^[.\s]+|[.\s]+$/g, "")
    .slice(0, 200)
    // Again after the cut: a name that went through is left as it is.
    .replace(/[.\s]+$/, "");
  return cleaned || fallback;
}

/** A compressed file's name, and what it is called once decompressed. */
const SUFFIXES: [RegExp, string][] = [
  [/\.(tgz|taz|tbz2?|txz|tzst|tlz)$/i, ".tar"],
  [/\.(gz|bz2|xz|zst|lz|lzma|lz4|z)$/i, ""],
];

/**
 * What the one file in a compressed stream is called: the stream's own name
 * without its compression (`models.tar.gz` is `models.tar`, `x.tgz` is
 * `x.tar`), or `fallback` when the name does not end in one.
 */
export function decompressedName(name: string, fallback: string): string {
  const base = name.split(/[/\\]/).pop() ?? "";
  for (const [suffix, replacement] of SUFFIXES) {
    if (suffix.test(base)) {
      const plain = base.replace(suffix, replacement);
      if (plain) return plain;
    }
  }
  return fallback;
}

/**
 * A member's name as the list shows it: relative. A disk image (dmg) and a
 * help file (chm) name their members from a root, `/docs/index.html`, which
 * would read as a folder called "" in the tree.
 */
export function memberPath(name: string): string {
  return name.replace(/^[/\\]+/, "");
}

/** The folder part of a member's name, or "". */
export function folderOf(name: string): string {
  const i = name.lastIndexOf("/");
  return i > 0 ? name.slice(0, i) : "";
}
