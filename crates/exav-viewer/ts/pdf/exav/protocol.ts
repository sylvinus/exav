/**
 * What the engine and its worker say to each other. One worker holds one
 * document. Pages are counted from 0 and lengths are points of the page as
 * shown, as in the module (`exav_viewer_pdf`).
 */

import type { PdfLayers } from "../engine.js";

/** A face for the Office modules to lay out with. */
export interface OfficeFont {
  family: string;
  bold: boolean;
  italic: boolean;
  data: ArrayBuffer;
}

/** What opening an Office file takes besides its bytes. */
export interface OfficeOpen {
  /** Regular, bold, italic, bold italic and the spreadsheets' face, for text no other font has. */
  fallback: ArrayBuffer[];
  /** `setLimits` of the module, in its order; 0: none. */
  limits: number[];
  /** Word: the first pages alone, where the file can be cut. */
  early?: number;
}

/** Lower goes first. */
export const RANKS = { screen: 0, data: 1, near: 2, thumbnail: 3 } as const;
export type Rank = (typeof RANKS)[keyof typeof RANKS];

/** The side of a tile, in device pixels. */
export const TILE = 1024;

/** A drawing of `width` x `height` device pixels whose pixel (0, 0) is the page's point (x, y) / scale. */
export interface DrawJob {
  type: "draw";
  id: number;
  page: number;
  /** Device pixels per point, the screen's ratio included. */
  scale: number;
  x: number;
  y: number;
  width: number;
  height: number;
  /** 0xRRGGBBAA. */
  background: number;
  /** What is meant for paper, not the screen. */
  use?: "print";
  rank: Rank;
}

export interface DataJob {
  type: "text" | "links" | "outline" | "labels" | "find" | "comments" | "layers" | "files" | "file";
  id: number;
  /** -1 for the outline, the labels, the layers and a `file`; `files` also takes -2 (`pdf.rs`, `attachments`). */
  page: number;
  /** Most files a `files` lists (0: all). */
  maxFiles?: number;
  /** The file a `file` reads, and most bytes of it (0: any). */
  file?: string;
  maxBytes?: number;
  rank: Rank;
  maxDepth?: number;
  maxEntries?: number;
  /** What a find looks for. */
  query?: string;
}

export type Job = DrawJob | DataJob;

export type ToWorker =
  /** `comments: false`: the sticky notes are drawn without their icon. `keepPictures`: `PdfOptions.maxKeptPictureBytes`. */
  | { type: "open"; data: ArrayBuffer; comments?: false; keepPictures?: number; office?: OfficeOpen }
  /** The answer to the worker's `wants`. */
  | { type: "office-fonts"; fonts: OfficeFont[] }
  /** A file of `size` bytes that comes by parts: `feed`, then `ready`. */
  | { type: "open-ranged"; size: number; comments?: false; keepPictures?: number }
  | { type: "feed"; offset: number; data: ArrayBuffer }
  /** What job `id` was missing has been fed; `null`: what opening was. */
  | { type: "ready"; id: number | null }
  /** The answer to the worker's `password`. */
  | { type: "password"; password: string }
  /** The font files there are (the module's `setFonts`), then `add-font` for each to be had. */
  | { type: "set-fonts"; latin: ArrayBuffer; package: ArrayBuffer | null }
  | { type: "add-font"; name: string; data: ArrayBuffer }
  /** Pages drawn from here on use them. */
  | { type: "apply-fonts" }
  /** The layers off from here on, `number.generation` each, separated by commas. */
  | { type: "set-layers"; off: string }
  /** The page is off the screen: its kept pictures are given back. */
  | { type: "forget"; page: number }
  /** Characters of a `fonts` message to draw with the device's fonts and give to the module: answered by `glyphs-given`. */
  | { type: "draw-glyphs"; glyphs: Uint32Array }
  | Job
  | { type: "cancel"; id: number }
  | { type: "rank"; id: number; rank: Rank };

export interface TextData {
  text: string;
  starts: Uint32Array;
  /** 10 numbers a run: a b c d e f size width flags mcid. */
  runs: Float64Array;
  /** Start and end along the baseline, for each code point of `text`. */
  edges: Float32Array;
  order: Uint32Array;
  gaps: string;
  /** The page's part of the structure tree, where the file has one. */
  structure?: StructureData;
}

/** An element of the structure tree (`pdf.rs`, `structure`). */
export interface StructElement {
  role: string;
  /** An element before this one; absent at the top. */
  parent?: number;
  alt?: string;
  lang?: string;
  /** Of a table cell. */
  scope?: string;
  colSpan?: number;
  rowSpan?: number;
}

export interface StructureData {
  /** A parent comes before its children. */
  elements: StructElement[];
  /** The page's marked content in reading order: its MCID and the element that holds it. */
  content: [number, number][];
  /** The document's language. */
  lang?: string;
}

/** A place in the document: the page (0-based) and how far down it, in points, when it says. */
export interface Place {
  page: number;
  y: number | null;
}

export interface LinkData {
  /** `[x, y, width, height]` each. */
  areas: number[][];
  url?: string;
  to?: Place;
  /** A named action's name, as the file wrote it. */
  named?: string;
}

export interface OutlineEntryData {
  title: string;
  level: number;
  to: Place;
}

export interface OutlineData {
  entries: OutlineEntryData[];
  /** What an Office file's leaves out, as a tile's. */
  gaps: string;
}

/** The module's gaps (`Gap`'s messages), as the warnings that say them. */
const GAPS: Record<string, string> = {
  "the time limit of the page ran out": "pdf_page_time",
  "the page is larger than the scene limit, and is cut": "pdf_page_cut",
  "more pixels were asked for than the limit allows": "pdf_page_cut",
  "a stream is over the object size limit, and is cut": "pdf_page_cut",
  "a picture is over the pixel limit": "pdf_picture_too_large",
  "a picture did not decode": "pdf_picture_unreadable",
  "a font is missing: its text is not drawn as written": "pdf_font_missing",
  "an annotation did not load": "pdf_annotation",
  "the file is damaged and was read in part: pages may be missing": "pdf_damaged",
  // Its page is blank; the warning names it.
  "the page is lost: the file is damaged": "pdf_page_lost",
};

/** The warnings that say `gaps`, a line each. */
export const warningsOf = (gaps: string): string[] =>
  gaps
    .split("\n")
    .filter(Boolean)
    .map((gap) => GAPS[gap] ?? "pdf_content_missing");

/** A page's matches: each the quads it covers, 8 numbers a quad, in points of the page. */
export type MatchData = number[][][];

/** A markup annotation of a page (`pdf.rs`, `notes`). */
export interface NoteData {
  type: string;
  /** `[x, y, width, height]`, in points of the page. */
  area?: number[];
  id?: string;
  replyTo?: string;
  author?: string;
  contents?: string;
  date?: string;
  /** A review state a reply sets ("Accepted"). */
  state?: string;
  /** Grouped with `replyTo`, not a reply to it. */
  grouped?: boolean;
  /** In a layer that is off, or a note the file says not to show. */
  hidden?: boolean;
  attachment?: { name: string };
}

/** The files of a document, or of a page (`pdf.rs`, `attachments`). */
export interface FilesData {
  files: { id: string; name: string; description?: string; size?: number }[];
  cut?: boolean;
}

export type Answer = TextData | LinkData[] | OutlineData | MatchData | NoteData[] | PdfLayers | FilesData | Uint8Array | string[] | null;

export type FromWorker =
  /** The module is loaded: a failure from here on is the document's. */
  | { type: "loaded" }
  | { type: "unavailable"; message: string }
  | { type: "opened"; pages: number; /** Width and height of each page. */ sizes: Float64Array; warnings: string[]; /** False: the first pages of more. */ complete?: boolean; early?: "exact" | "near"; /** Of each slide. */ speakerNotes?: string[]; /** A Word file has comments: all of them are given, or not. */ comments?: "all" | "cut" }
  /** The fonts an Office file asks for, as the module's `open` says them. */
  | { type: "wants"; needs: string }
  | { type: "open-failed"; message: string }
  /** The document needs a password, or (`wrong`) another one than was given. */
  | { type: "password"; wrong: boolean }
  /** A part of a drawing, at (x, y) of it. `image` is its RGBA bytes. */
  | { type: "tile"; id: number; x: number; y: number; width: number; height: number; image: ArrayBuffer; gaps: string; /** The page lacks characters that fonts may give. */ fonts: boolean }
  /**
   * A page as recorded lacks characters: the files that may have them, whether
   * some have no font at all, and those no file has (the module's
   * `missingGlyphs`). Sent before its tiles.
   */
  | { type: "fonts"; page: number; wanted: string[]; lacking: boolean; glyphs: Uint32Array }
  /** How many of `draw-glyphs` the device had. */
  | { type: "glyphs-given"; given: number }
  /** `files`: what a text or a find looked up which is not there (CMaps, standard fonts). */
  | { type: "done"; id: number; value?: Answer; files?: string[] }
  | { type: "failed"; id: number; message: string }
  /** Ranges to read, as `from, to` pairs, for job `id` or for opening. */
  | { type: "need"; id: number | null; ranges: Float64Array }
  /** A file in parts that cannot be read so: this worker is of no more use. */
  | { type: "whole" }
  /** A trap: this worker is of no more use. */
  | { type: "trapped"; id: number | null; message: string };
