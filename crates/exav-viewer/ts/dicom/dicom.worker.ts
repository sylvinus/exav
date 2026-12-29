// The DICOM module (exav_viewer_dicom.wasm): exav-render's DICOM reader and
// the picture decoders it calls. The page gets back pixels and text.
import init, { openDicom, type DicomFile } from "../../wasm/exav_viewer_dicom.js";

import { serve } from "../core/worker-host.js";
import { CLOSED, type Reply, type Request } from "./engine.js";

let ready: Promise<unknown> | null = null;
let file: DicomFile | null = null;

serve<Request, Reply>(async (request) => {
  ready ??= init();
  await ready;
  if (request.op === "open") {
    file?.free();
    file = null;
    const { bytes, limits: l } = request;
    file = openDicom(bytes, l.maxInflatedBytes, l.maxFrameBytes, l.maxElements, l.maxTags);
    return { value: { json: file.info() } };
  }
  if (!file) throw new Error(CLOSED);
  if (request.op === "document") {
    const document = file.document() ?? null;
    return { value: { document }, transfer: document ? [document.buffer as ArrayBuffer] : [] };
  }
  const picture = file.render(request.index, request.center, request.window);
  const value = {
    width: picture.width,
    height: picture.height,
    rgba: picture.rgba,
    center: picture.center,
    window: picture.window,
    cut: picture.cut,
  };
  picture.free();
  return { value, transfer: [value.rgba.buffer as ArrayBuffer] };
});
