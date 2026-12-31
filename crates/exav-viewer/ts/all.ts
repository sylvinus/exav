/**
 * `@exav/viewer/all`: every built-in plugin, for a host that opens
 * everything. Importing it makes the host's bundler resolve every engine, so
 * every optional peer dependency must be installed; a host that opens only
 * some formats imports their plugins from their own subpaths instead.
 */
import { archive, type ArchiveOptions } from "./archive/index.js";
import { dwg, dxf, type CadOptions } from "./cad/plugin.js";
import type { BuiltinPlugin } from "./core/types.js";
import { ifc, type IfcOptions } from "./ifc/index.js";
import { step, type StepOptions } from "./step/index.js";
import { dicom, type DicomOptions } from "./dicom/index.js";
import { image, type ImageOptions } from "./image/index.js";
import { invoice, type InvoiceOptions } from "./invoice/index.js";
import { audio, video } from "./media/index.js";
import { gltf, obj, ply, stl, threemf, type ModelOptions } from "./model/index.js";
import { csv, docx, pptx, xlsx, type OfficeOptions } from "./office/index.js";
import { pdf, type PdfOptions } from "./pdf/index.js";
import { text, type TextOptions } from "./text/index.js";

export interface AllOptions {
  text?: TextOptions;
  pdf?: PdfOptions;
  image?: ImageOptions;
  office?: OfficeOptions;
  cad?: CadOptions;
  ifc?: IfcOptions;
  step?: StepOptions;
  model?: ModelOptions;
  invoice?: InvoiceOptions;
  dicom?: DicomOptions;
  archive?: ArchiveOptions;
}

export function allPlugins(o: AllOptions = {}): BuiltinPlugin<any>[] {
  return [
    pdf(o.pdf),
    image({ wasmDecoders: true, ...o.image }),
    dwg(o.cad),
    dxf(o.cad),
    video(),
    audio(),
    ifc(o.ifc),
    step(o.step),
    stl(o.model),
    obj(o.model),
    ply(o.model),
    gltf(o.model),
    threemf(o.model),
    invoice(o.invoice),
    dicom(o.dicom),
    docx(o.office),
    xlsx(o.office),
    pptx(o.office),
    csv(o.office),
    text(o.text),
    archive(o.archive),
  ];
}
