/**
 * The words of the DICOM page in English. They are here and not in
 * `core/messages.ts`, which every page loads: these come with the DICOM
 * renderer. A `translate` that has a key `dicom_<key>` answers first: a host's,
 * or the built-in one in a language of `core/locales/`.
 */
import type { MessageKey, Translate } from "../core/messages.js";

export const WORDS = {
  notice: "Not for diagnosis. This viewer is not a medical device.",
  level: "Level",
  window: "Window",
  reset: "Reset window",
  drag_window: "Drag: window",
  drag_move: "Drag: move",
  frame: "Frame {{current}} of {{total}}",
  tags: "Data elements",
  technical: "How the picture is stored",
  other: "Everything else, which can identify the patient ({{count}})",
  col_tag: "Tag",
  col_name: "Name",
  col_value: "Value",
  unlisted: "Elements not listed: {{count}}",
  compression: "The picture is not shown: its compression is not read here ({{detail}}).",
  layout: "The picture is not shown: its pixel layout is not read here ({{detail}}).",
  damaged: "The picture is not shown: it is damaged.",
  too_large: "Not shown: larger than the limits of this viewer.",
  no_picture: "This file holds no picture.",
  unreadable: "This file could not be read as DICOM.",
  note_overlay: "Overlays in the file are not drawn.",
  note_damaged: "The file is cut short or damaged: not all of it was read.",
  frame_cut: "This picture is incomplete: a part of what is shown is not what was recorded.",
  note_elements: "Too many data elements: the rest of the file was not read.",
  missing_frames: "Frames the file declares and does not hold: {{count}}",
  document_unread: "The file holds a document that is not opened here ({{detail}}).",
} satisfies Record<string, string>;

export type Key = keyof typeof WORDS;

export type Say = (key: Key, vars?: Record<string, string | number>) => string;

export function words(translate?: Translate): Say {
  return (key, vars = {}) => {
    const own = `dicom_${key}` as MessageKey;
    const theirs = translate?.(own, vars);
    if (theirs !== undefined && theirs !== own) return theirs;
    return WORDS[key].replace(/\{\{(\w+)\}\}/g, (_, name: string) => String(vars[name] ?? ""));
  };
}
