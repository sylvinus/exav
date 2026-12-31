/**
 * What the workers use of the Office modules (`exav_viewer_office_*`,
 * `src/office.rs`). Pages and sheets are counted from 0; a page's lengths are
 * points, a sheet's CSS pixels at zoom 1.
 */
import type { PdfModule } from "../../pdf/exav/scheduler.js";

export interface OfficeCommon {
  setLimits(expandedBytes: number, entries: number, partBytes: number, pages: number, sheetCells: number, picturePixels: number, comments: number, commentBytes: number): void;
  setFallback(regular: Uint8Array, bold: Uint8Array, italic: Uint8Array, boldItalic: Uint8Array, sheet: Uint8Array): void;
  /** `{"families":[..],"chars":[[first,last],..]}`. Throws `password` or `wrong-password`. */
  open(data: Uint8Array, password?: string): string;
  addFont(family: string, bold: boolean, italic: boolean, data: Uint8Array): void;
  /** The file's characters no font given has, as `giveGlyphs` takes them. */
  missingGlyphs(): Uint32Array;
  addGlyph(ch: number, flags: number, em: number, width: number, height: number, left: number, top: number, advance: number, alpha: Uint8Array): boolean;
  /** Makes a font of the glyphs added. */
  useGlyphs(): void;
}

/** Word and PowerPoint. */
export interface PagesModule extends OfficeCommon {
  /** Word alone: as `open`, with `"early"`; undefined: nothing is open. */
  openEarly?(data: Uint8Array, password: string | undefined, pages: number): string | undefined;
  /** `{"pages":n,"gaps":[..]}`, with `"comments"` for a Word file that has some. */
  layout(): string;
  /** Word alone: `{"notes":[..]}`, a `CommentData` each. */
  comments?(page: number): string;
  pageSize(page: number): Float64Array;
  tile(page: number, scale: number, x: number, y: number, width: number, height: number, background: number): ReturnType<PdfModule["tile"]>;
  text(page: number): ReturnType<PdfModule["text"]>;
  links(page: number): string;
  outline(maxDepth: number, maxEntries: number): string;
}

/** `dest` of a link or an outline entry: `page:y`. */
export function place(dest: string): string | undefined {
  const at = /^(\d+):(-?[\d.]+)$/.exec(dest);
  return at ? JSON.stringify({ page: Number(at[1]), fit: "XYZ", y: Number(at[2]) }) : undefined;
}

/** The module as the PDF scheduler drives one: a page is drawn whole in a call, so there is nothing to record. */
export function asPdfModule(office: PagesModule): PdfModule {
  const none = () => {};
  return {
    needs: () => new Float64Array(0),
    missing: () => new Float64Array(0),
    begin: () => true,
    resume: () => true,
    cancel: none,
    wanted: () => "",
    lacking: () => false,
    missingGlyphs: () => new Uint32Array(0),
    applyFonts: none,
    tile: (page, scale, x, y, width, height, background) => office.tile(page, scale, x, y, width, height, background),
    text: (page) => office.text(page),
    links: (page) => office.links(page),
    notes: (page) => office.comments?.(page) ?? '{"notes":[]}',
    attachments: () => '{"files":[]}',
    attachment: () => new Uint8Array(0),
    layers: () => '{"layers":[]}',
    setLayers: none,
    structure: () => '{"elements":null,"content":[]}',
    destination: place,
    outline: (depth, entries) => office.outline(depth, Math.min(entries, 0xffffffff)),
    labels: () => '{"labels":null}',
    find: () => '{"matches":[]}',
  };
}
