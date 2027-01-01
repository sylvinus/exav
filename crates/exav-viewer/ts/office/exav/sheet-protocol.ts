/** What the sheet view and its worker say to each other (`createWorkerHost`). Sheets, rows and columns are counted from 0. */
import type { OfficeFont, OfficeOpen } from "../../pdf/exav/protocol.js";

export type SheetRequest =
  | { op: "open"; data?: ArrayBuffer; password?: string; office: OfficeOpen }
  | { op: "fonts"; fonts: OfficeFont[] }
  | { op: "sheet"; sheet: number }
  | { op: "width"; sheet: number; col: number; width: number }
  /** `width` x `height` pixels whose first is the sheet's point (x, y) / scale. */
  | { op: "draw"; sheet: number; scale: number; x: number; y: number; width: number; height: number }
  | { op: "cells"; sheet: number; top: number; left: number; bottom: number; right: number }
  | { op: "content"; sheet: number; row: number; col: number }
  | { op: "find"; sheet: number; query: string; max: number }
  /** The pages the sheet is printed on: width and height in points. `file`, `date` and `time` are what its headers may name. */
  | { op: "pages"; sheet: number; file: string; date: string; time: string }
  /** `draw`, of a printed page, `scale` in pixels a point. */
  | { op: "page"; sheet: number; page: number; scale: number; x: number; y: number; width: number; height: number };

export interface SheetList {
  sheets: { name: string; hidden?: true; /** `#rrggbb` */ color?: string }[];
  /** The one the file was saved on. */
  active: number;
  gaps: string[];
}

export interface SheetData {
  /** Up to the last cell, chart or picture. */
  rows: number;
  cols: number;
  /** What is shown: some empty rows and columns more. */
  gridRows: number;
  gridCols: number;
  defaultRowHeight: number;
  defaultColWidth: number;
  frozenRows: number;
  frozenCols: number;
  /** `[index, size]`, by index: those of another size than the default; 0 is hidden. */
  rowSizes: [number, number][];
  colSizes: [number, number][];
  comments: { row: number; col: number; author: string; text: string }[];
  links: { top: number; left: number; bottom: number; right: number; url?: string; location?: string }[];
  /** Top, left, bottom and right of the merged cells. */
  merges: [number, number, number, number][];
}

export interface Drawn {
  image: ArrayBuffer;
  gaps: string;
}

export interface Found {
  matches: [number, number][];
  capped: boolean;
}

/** The answer to each `op`. */
export interface SheetAnswers {
  open: { needs: string } | { password: "password" | "wrong-password" };
  fonts: SheetList;
  sheet: SheetData;
  width: null;
  draw: Drawn;
  cells: string;
  content: { text: string; formula?: string };
  find: Found;
  pages: [number, number][];
  page: Drawn;
}
