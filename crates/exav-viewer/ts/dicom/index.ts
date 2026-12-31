/**
 * `@exav/viewer/dicom`: DICOM files (PS3.10), told by their bytes. Frames of
 * the picture with window and level, the list of data elements, and an
 * encapsulated document. Read in WebAssembly in a worker
 * (`exav_viewer_dicom.wasm`, loaded when a DICOM file is opened).
 *
 * Not made or checked for diagnosis, and the page says so. A compression or a
 * pixel layout that is not read is named. The elements that can name a person
 * are folded.
 */
import { MATCHERS } from "../core/formats.js";
import type { BuiltinPlugin } from "../core/types.js";

export interface DicomOptions {
  /** Largest file read, in bytes. 0: no limit. Default 512 MiB. */
  maxBytes?: number;
  /** Most bytes a deflated data set may inflate to. 0: no limit. Default 512 MiB. */
  maxInflatedBytes?: number;
  /** Most memory one frame may take while it is decoded. 0: no limit. Default 512 MiB. */
  maxFrameBytes?: number;
  /** Most data elements, items and fragments read. 0: no limit. Default 2,000,000. */
  maxElements?: number;
  /** Most data elements listed. 0: no limit. Default 5,000. */
  maxTags?: number;
  /** Time each request to the reader may take, in milliseconds. 0: no limit. Default 30,000. */
  timeoutMs?: number;
}

export const dicom = (options: DicomOptions = {}): BuiltinPlugin<DicomOptions> => ({
  id: "dicom",
  match: MATCHERS.dicom,
  capabilities: ["zoom"],
  options,
  load: () => import("./renderer.js").then((m) => m.renderer),
  prefetch: () => import("./renderer.js").then((m) => m.prefetch()),
});
