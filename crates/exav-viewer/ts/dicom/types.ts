/** `Dicom::info_json` (exav-render). Every text is the file's own. */
export interface DicomInfo {
  syntax: { uid: string; name: string };
  /** Null when there is no picture to show, and `reason` says why. */
  image: {
    frames: number;
    /** What the file says; more than `frames` when some are not there. */
    declared: number;
    rows: number;
    cols: number;
    /** Height of a pixel over its width. */
    aspect: number;
    color: boolean;
    bits: number;
    signed: boolean;
    photometric: string;
  } | null;
  reason: { code: string; detail: string } | null;
  /** The encapsulated document. */
  document: { mime: string; size: number } | null;
  /** `[depth, "GGGG,EEEE", name, value, open]`; open: names no person, place, date or identifier. */
  tags: [number, string, string, string, 0 | 1][];
  unlisted: number;
  notes: string[];
}

export interface DicomFrame {
  width: number;
  height: number;
  rgba: Uint8Array;
  /** Absent for a colour frame. */
  center?: number;
  window?: number;
  /** The data of the frame ends early: a part of it is not what was recorded. */
  cut: boolean;
}

export interface DicomLimits {
  maxInflatedBytes: number;
  maxFrameBytes: number;
  maxElements: number;
  maxTags: number;
}
