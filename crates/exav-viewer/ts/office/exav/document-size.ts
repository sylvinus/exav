/** How large a Word file's body is, inflated, by its ZIP directory; 0 where that is not to be read (an encrypted file). */
import { isZip, zipDirectory } from "../zip.js";

export async function documentBytes(bytes: Uint8Array, signal: AbortSignal): Promise<number> {
  if (!isZip(bytes)) return 0;
  const directory = await zipDirectory(bytes, signal).catch(() => null);
  return directory?.members.get("word/document.xml") ?? 0;
}
