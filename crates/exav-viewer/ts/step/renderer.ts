// The IFC renderer's view of parts, for STEP.
import { partsRenderer, TooLarge } from "../ifc/renderer.js";
import { DEFAULT_MAX_PARTS } from "../model/engine.js";

export { prefetch } from "../ifc/renderer.js";

/** For what the file gives no colour: a light steel grey. */
const GREY = "#b4bac2";

const channel = (v: number) =>
  Math.round(v * 255)
    .toString(16)
    .padStart(2, "0");

/** A `.stpz` is a gzipped STEP file: inflated to at most `maxBytes` (0: no limit). Anything else is returned as it is. */
export async function unpack(file: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  if (file[0] !== 0x1f || file[1] !== 0x8b) return file.slice();
  const reader = new Blob([file.slice()]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (maxBytes > 0 && total > maxBytes) {
      await reader.cancel();
      throw new TooLarge(`the file inflates past ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

export const renderer = partsRenderer({
  unpack,
  kind: "step",
  label: "STEP",
  request: (options) => ({ maxParts: options.maxParts ?? DEFAULT_MAX_PARTS }),
  look: (color) =>
    color
      ? { rgb: [color[0], color[1], color[2]], alpha: color[3] }
      : { rgb: [1, 3, 5].map((i) => parseInt(GREY.slice(i, i + 2), 16) / 255) as [number, number, number], alpha: 1 },
  swatch: (_name, color) => (color ? `#${channel(color[0])}${channel(color[1])}${channel(color[2])}` : GREY),
  hidden: new Set(),
  details: false,
  // A tenth of a millimetre.
  smallest: 1e-4,
});
