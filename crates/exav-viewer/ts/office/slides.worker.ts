// exav-render's slides module (exav_viewer_slides.wasm): the page gets back the PPTX.
import init, { convertSlides } from "../../wasm/exav_viewer_slides.js";

import { serve } from "../core/worker-host.js";
import type { SlideRequest, SlideResult } from "./slides.js";

serve<SlideRequest, SlideResult>(init, async ({ bytes, format, maxShapes, maxMemory }) => {
  const converted = convertSlides(new Uint8Array(bytes), format, maxShapes, maxMemory, Infinity);
  try {
    const pptx = converted.takePptx();
    return {
      value: { pptx: pptx.buffer as ArrayBuffer, slides: converted.slides, warnings: converted.warnings },
      transfer: [pptx.buffer as ArrayBuffer],
    };
  } finally {
    converted.free();
  }
});
