/** Saving a file held by the viewer to the user's disk. */
import { safeFileName } from "../archive/names.js";

/** `of`: whose file it is, for a host that allows one and not the other (the frame's `save`). */
export type Saver = (name: string, bytes: Uint8Array, of?: "pdf") => void;

/** Downloads `bytes` from this page, under a name a file system takes and as no type a browser opens. */
export function downloadFile(name: string, bytes: Uint8Array): void {
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = safeFileName(name);
  document.body.append(a);
  a.click();
  a.remove();
  // After the click has been handled, which Safari does later.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

let saver: Saver = downloadFile;

export const saveFile: Saver = (name, bytes, of) => saver(name, bytes, of);

/** For a page that cannot download itself: the sandboxed frame hands the file to its host. */
export function setSaver(next: Saver): void {
  saver = next;
}
