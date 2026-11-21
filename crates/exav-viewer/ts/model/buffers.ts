import { createSourceReader } from "../core/source.js";
import { resolveInTree } from "../core/tree.js";
import type { FileTree } from "../core/types.js";

/** The bytes of the files a model reads from the tree around it held at once (1 GiB): `ModelOptions.maxBufferBytes`. */
export const DEFAULT_MAX_BUFFER_BYTES = 1024 * 1024 * 1024;

/**
 * The files a model names (`uris`, as the document writes them: for a glTF
 * relative and percent-encoded, which `encoded` says; an OBJ's names are not)
 * that the tree has, by the name that names each. One it does not have is
 * left out, and the reader says so, as it does for the ones past `maxBytes`
 * (0: no limit; a value that is not a number or is negative leaves them all
 * out).
 */
export async function readBuffers(tree: FileTree, uris: string[], signal: AbortSignal, maxBytes: number, encoded = true): Promise<{ name: string; bytes: ArrayBuffer }[]> {
  const limit = maxBytes === 0 ? Infinity : maxBytes;
  const out: { name: string; bytes: ArrayBuffer }[] = [];
  let held = 0;
  for (const uri of uris) {
    let path = uri;
    if (encoded) {
      try {
        path = decodeURIComponent(uri);
      } catch {
        // A name that is not valid percent-encoding is looked for as written.
      }
    }
    const found = resolveInTree(tree, path);
    if (found === null) continue;
    const reader = createSourceReader(await tree.open(found, signal), signal);
    try {
      const bytes = (await reader.bytes()).slice();
      held += bytes.byteLength;
      if (!(held <= limit)) break;
      out.push({ name: uri, bytes: bytes.buffer as ArrayBuffer });
    } finally {
      reader.dispose();
    }
  }
  return out;
}
