import type { BuiltinErrorCode } from "./types.js";
import type { ARCHIVE_REFUSALS } from "./vocab.js";
import { say, WordTables, type LoadedLanguage, type Words } from "./languages.js";
import { LOCALE_FILES } from "./locales.js";

export { builtinLanguage, languageDirection, LANGUAGES, type Language, type LoadedLanguage, type Words } from "./languages.js";

/** The keys every locale must word: a built-in error code ("error" for a PDF, `error_<code>` for the others) and the reasons an archive's member is not shown. */
type ErrorMessageKey = "error" | `error_${Exclude<BuiltinErrorCode, "pdf">}` | (typeof ARCHIVE_REFUSALS)[number];

/**
 * The message key for `status.error.code`: "error" for `pdf`, `error_<code>` for
 * the others. A host's own code gets a key its table may not have: translate it,
 * and when the result is the key itself, show `error_file` instead.
 */
export const errorKey = (code: string): MessageKey => (code === "pdf" ? "error" : (`error_${code}` as MessageKey));

/**
 * The built-in strings in English, which need no loading. The other languages
 * are in `locales/`, a file each, which also holds the words of the DICOM and
 * invoice pages (`dicom_`, `invoice_`). A
 * host with its own i18n passes `translate` instead. Plural keys are written
 * without their suffix (`_one`, `_other`...) and receive `count`.
 */
export const MESSAGES = {
  en: {
    archive_back: "Back to the archive",
    archive_failed_member: "This file could not be extracted.",
    archive_member_encrypted: "This file is encrypted.",
    archive_member_unsupported: "This file could not be read out of the archive.",
    archive_members_one: "{{count}} file",
    archive_members_other: "{{count}} files",
    archive_no_reader: "This file cannot be shown here.",
    archive_partial: "{{shown}} of {{total}} files listed",
    background: "Background",
    background_dark: "Dark",
    background_light: "Light",
    categories: "Categories",
    close: "Close",
    converting_model: "Preparing the model… {{percent}}%",
    counter: "{{current}} / {{total}}",
    download: "Download",
    drag_pan: "Move the page",
    drag_select: "Select text",
    drawing: "Preparing the image…",
    drawing_panel: "Drawing",
    empty_model: "This model has nothing to show.",
    error: "The preview could not be shown.",
    error_archive: "This archive could not be opened.",
    error_damaged: "This file is damaged and cannot be shown.",
    error_drawing: "The drawing could not be shown.",
    error_drawing_version: "This drawing is saved in a format older than AutoCAD 2.1, which cannot be shown here.",
    error_file: "This file could not be shown.",
    error_image: "The image could not be shown.",
    error_image_no_preview: "This camera RAW file holds no preview to show.",
    error_media: "This device cannot play this file.",
    error_model: "This model could not be shown.",
    error_needs_converter: "This format can only be shown with a converter that is not installed here.",
    error_office: "This document could not be shown.",
    error_pdf_engine: "The PDF engine of this viewer cannot run in this browser.",
    error_text: "This text could not be shown.",
    error_text_binary: "This file is not text, so it cannot be shown here.",
    error_wrong_type: "This file is not of the type its name says, so it cannot be shown.",
    error_too_large: "This file holds more data than can be shown safely, so it was not opened.",
    error_too_compressed: "This file is compressed far more than a real document is, so it was not opened.",
    error_too_many_entries: "This file holds too many parts to be shown safely, so it was not opened.",
    find_count: "{{current}} of {{count}}",
    find_count_more: "{{current}} of more than {{count}}",
    find_label: "Find in the drawing",
    find_next: "Next match",
    find_none: "No match",
    find_prev: "Previous match",
    find_label_document: "Find in the document",
    find_searching: "Searching…",
    fullscreen: "Full screen",
    fullscreen_exit: "Leave full screen",
    info_area: "Surface area",
    info_flipped_one: "{{count}} edge where the facets disagree on which side is out",
    info_flipped_other: "{{count}} edges where the facets disagree on which side is out",
    info_nonmanifold_one: "{{count}} edge shared by more than two facets",
    info_nonmanifold_other: "{{count}} edges shared by more than two facets",
    info_open_one: "{{count}} open edge",
    info_open_other: "{{count}} open edges",
    info_measuring: "Measuring the part…",
    info_no_area_one: "{{count}} triangle of no area is not drawn; the figures count it.",
    info_no_area_other: "{{count}} triangles of no area are not drawn; the figures count them.",
    info_partial: "Figures of the part read: the file holds more triangles than were read.",
    info_points: "Points drawn",
    info_unavailable: "The figures of the part are not available.",
    info_shells: "Pieces",
    info_size: "Size",
    info_triangles: "Triangles drawn",
    info_unit_mm: "STL files state no unit: sizes are read as millimetres, as slicers do.",
    info_unit_none: "This file states no unit: the figures have none.",
    info_volume: "Volume",
    info_volume_none: "Not given: the surface is not a closed solid.",
    info_watertight: "Closed surface: no open edge.",
    invoice_back: "Back to the invoice",
    layers: "Layers",
    layers_all: "All",
    layers_none: "None",
    layouts: "Layouts",
    link_confirm: "The document links to {{url}}. Open it in a new tab?",
    link_confirm_mail: "The document links to {{url}}. Write this email in your mail program?",
    pdf_font_loading: "Text is loading…",
    save_confirm: "Save this file from the document ({{size}})?\n\n{{name}}",
    link_page: "Page {{page}}",
    loading: "Loading the document…",
    loading_model: "Loading the model…",
    model_panel: "Model",
    model_space: "Model space",
    next: "Next",
    open_in_tab: "Open in a new tab",
    page_of: "Page {{current}} / {{total}}",
    page_short: "Page {{page}}",
    page_box: "Page",
    page_labelled: "{{label}}, {{current}} of {{total}}",
    page_plain: "{{current}} of {{total}}",
    page_none: "No page {{page}}",
    comment: "Comment",
    comment_by: "Comment by {{author}}",
    comment_file: "Attached file: {{name}}",
    comments: "Comments",
    comments_page: "Page {{page}}",
    comments_more: "Not all comments are listed.",
    attachments: "Attached files",
    attachments_more: "Not all files are listed.",
    attachment_save: "Download {{name}}",
    attachment_too_big: "This file is too large to be read here.",
    pdf_back: "Back to the document",
    comments_show: "Show comments",
    comments_reading: "Reading the comments…",
    comments_none: "This document has no comments.",
    comment_resolved: "Resolved",
    password_label: "Password",
    password_needed: "This document is protected. Enter its password to open it.",
    password_open: "Open",
    password_wrong: "That password does not open this document. Try again.",
    panel_hide: "Hide the panel",
    part_panel: "Part",
    parts: "Parts",
    present: "Present",
    prev: "Previous",
    print: "Print",
    print_cancel: "Cancel printing",
    print_failed: "Nothing could be printed",
    slide_notes: "Speaker notes",
    sections: "Sections",
    sections_hide: "Hide the sections",
    selection: "Element",
    selection_details_cut: "More than the limit allows: the lists are cut.",
    selection_details_none: "The file says nothing more of this element.",
    selection_details_unavailable: "What the file says of this element is not available.",
    selection_details_waiting: "Reading what the file says…",
    selection_global_id: "GlobalId",
    selection_material: "Material",
    selection_none: "Tap an element to identify it.",
    selection_set_type: "of the type",
    selection_type: "Type",
    selection_unnamed: "Unnamed",
    sheet_cell: "Selected cell",
    sheet_copy_limit: "Too many cells to copy at once",
    sheet_hidden: "{{name}} (hidden)",
    sheets: "Sheets",
    slide_of: "Slide {{current}} / {{total}}",
    step_convert: "Converting the document…",
    step_engine: "Downloading the viewer…",
    step_file: "Downloading the document…",
    step_read: "Reading the document…",
    step_render: "Drawing the document…",
    step_start: "Starting the viewer…",
    storeys: "Storeys",
    unavailable_offline: "Not available offline",
    warning_external_references_one: "{{count}} external reference is not drawn.",
    warning_external_references_other: "{{count}} external references are not drawn.",
    warning_pdf_annotation_one: "{{count}} page has a comment or a form field that could not be drawn.",
    warning_pdf_annotation_other: "{{count}} pages have a comment or a form field that could not be drawn.",
    warning_pdf_content_missing_one: "{{count}} page has parts that could not be drawn.",
    warning_pdf_content_missing_other: "{{count}} pages have parts that could not be drawn.",
    warning_pdf_damaged: "The file is damaged: some pages or parts of them may be missing.",
    warning_pdf_font_missing_one: "{{count}} page has text in a font that is missing: it may be wrong or not shown.",
    warning_pdf_font_missing_other: "{{count}} pages have text in a font that is missing: it may be wrong or not shown.",
    warning_pdf_form: "This file holds a form of a kind that is not drawn (XFA).",
    warning_office_more_failed_one: "Only the first pages are shown: the rest of the document could not be laid out.",
    warning_office_more_failed_other: "Only the first pages are shown: the rest of the document could not be laid out.",
    warning_pdf_page_cut_one: "{{count}} page is too large to draw whole: part of it is left out.",
    warning_pdf_page_cut_other: "{{count}} pages are too large to draw whole: parts of them are left out.",
    warning_pdf_page_lost_one: "The file is damaged and {{count}} page is lost:",
    warning_pdf_page_lost_other: "The file is damaged and {{count}} pages are lost:",
    warning_pdf_page_not_drawn_one: "{{count}} page could not be drawn.",
    warning_pdf_page_not_drawn_other: "{{count}} pages could not be drawn.",
    warning_pdf_page_time_one: "{{count}} page took too long to draw and is shown in part.",
    warning_pdf_page_time_other: "{{count}} pages took too long to draw and are shown in part.",
    warning_pdf_picture_too_large_one: "{{count}} page has a picture too large to draw.",
    warning_pdf_picture_too_large_other: "{{count}} pages have pictures too large to draw.",
    warning_pdf_picture_unreadable_one: "{{count}} page has a picture that could not be read.",
    warning_pdf_picture_unreadable_other: "{{count}} pages have pictures that could not be read.",
    warning_pdf_text_cut_one: "{{count}} page has too much text: not all of it can be selected.",
    warning_pdf_text_cut_other: "{{count}} pages have too much text: not all of it can be selected.",
    warning_model_annotations: "Dimensions, tolerances and notes are not shown.",
    warning_model_damaged: "The file is damaged: what could be read is shown.",
    warning_model_inexact_faces_one: "{{count}} face is too intricate to draw exactly and may look wrong.",
    warning_model_inexact_faces_other: "{{count}} faces are too intricate to draw exactly and may look wrong.",
    warning_model_library_missing_one: "{{count}} material library is missing: the model is drawn in one colour.",
    warning_model_library_missing_other: "{{count}} material libraries are missing: the model is drawn in one colour.",
    warning_model_other_objects_one: "{{count}} object of type “other” is not drawn: a 3MF file may not build it.",
    warning_model_other_objects_other: "{{count}} objects of type “other” are not drawn: a 3MF file may not build them.",
    warning_model_partial: "The model is too large to show whole: part of it is left out.",
    warning_model_textures_bytes_one: "{{count}} texture is left out: the model's textures would take too much memory.",
    warning_model_textures_bytes_other: "{{count}} textures are left out: the model's textures would take too much memory.",
    warning_model_textures_count_one: "{{count}} texture is left out: the model has more textures than are shown.",
    warning_model_textures_count_other: "{{count}} textures are left out: the model has more textures than are shown.",
    warning_model_textures_scaled_one: "{{count}} texture is scaled down to the size limit.",
    warning_model_textures_scaled_other: "{{count}} textures are scaled down to the size limit.",
    warning_model_textures_unreadable_one: "{{count}} texture could not be read and is left out.",
    warning_model_textures_unreadable_other: "{{count}} textures could not be read and are left out.",
    warning_model_textures_ktx2_one: "{{count}} texture is in the KTX2 format, which is not read, and is left out.",
    warning_model_textures_ktx2_other: "{{count}} textures are in the KTX2 format, which is not read, and are left out.",
    warning_model_materials_simplified_one: "{{count}} material has an effect that is not drawn (sheen, iridescence, anisotropy or transmission), so it looks different.",
    warning_model_materials_simplified_other: "{{count}} materials have effects that are not drawn (sheen, iridescence, anisotropy or transmission), so they look different.",
    warning_model_truncated_one: "The model is too large to show whole: {{count}} element is left out.",
    warning_model_truncated_other: "The model is too large to show whole: {{count}} elements are left out.",
    warning_model_unsupported_one: "{{count}} piece of geometry is of a kind not drawn here.",
    warning_model_unsupported_other: "{{count}} pieces of geometry are of a kind not drawn here.",
    warning_outside_view_one: "{{count}} object lies outside the first view: zoom out to see it.",
    warning_outside_view_other: "{{count}} objects lie outside the first view: zoom out to see them.",
    warning_preview_shown: "Nothing in this drawing is of a kind drawn here: the picture saved with it is shown.",
    warning_proxy_without_graphics_one:
      "{{count}} custom object was saved without its graphics: only the application that made it can show it.",
    warning_proxy_without_graphics_other:
      "{{count}} custom objects were saved without their graphics: only the application that made them can show them.",
    warning_scene_truncated: "The drawing is too large to show whole: part of it is left out.",
    warning_raw_small_preview: "Only a small preview of this photo can be shown.",
    warning_raw_uncorrected: "A lens or sensor correction of this photo could not be applied.",
    warning_source_read_whole: "The server does not send parts of the file: all of it was downloaded.",
    warning_source_not_in_parts: "This file could not be read in parts: all of it was downloaded.",
    warning_text_html_source: "HTML is shown as source text, not as a page.",
    warning_text_long_lines_one: "{{count}} very long line is cut.",
    warning_text_long_lines_other: "{{count}} very long lines are cut.",
    warning_text_markdown_failed: "The Markdown could not be read: it is shown as plain text.",
    warning_text_format_failed: "The file could not be formatted: it is shown as plain text.",
    warning_text_not_json: "This is not valid JSON: it is shown as plain text.",
    warning_text_not_xml: "This is not well-formed XML: it is shown as well as it can be read.",
    warning_text_truncated: "The file is too large to show whole: only its beginning is shown.",
    warning_unknown_entities_one: "{{count}} object is of a kind not drawn here.",
    warning_unknown_entities_other: "{{count}} objects are of a kind not drawn here.",
    zoom_fit: "Fit to the window",
    zoom_in: "Zoom in",
    zoom_out: "Zoom out",
  },
} as const satisfies Record<string, Record<ErrorMessageKey, string> & Record<string, string>>;

type Strings = (typeof MESSAGES)["en"];
type Base<K> = K extends `${infer B}_one` | `${infer B}_other` ? B : K;

/** Every message key, plural keys without their suffix. */
export type MessageKey = Base<keyof Strings>;

/** A size in the locale's words: bytes, kB, MB or GB, one decimal below 10. */
export function bytesText(language: string, bytes: number): string {
  const units = ["byte", "kilobyte", "megabyte", "gigabyte"] as const;
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return new Intl.NumberFormat(language, { style: "unit", unit: units[i], maximumFractionDigits: v < 10 && i > 0 ? 1 : 0 }).format(v);
}

export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;

const TABLES = new WordTables(MESSAGES, LOCALE_FILES);

/**
 * Loads the strings of `locale` where they come in a file of their own (see
 * `LANGUAGES`): at once for those in `MESSAGES`, and `false` when the file
 * could not be fetched. The React components do it themselves.
 */
export const loadLanguage = (locale?: string): Promise<boolean> => TABLES.load(locale);

/**
 * Gives the strings of a language from the host's own bundle, so that none is
 * fetched: `addLanguage("it", it)`, `it` from `@exav/viewer/locales/it`.
 * Before the first component is rendered.
 */
export const addLanguage = (language: LoadedLanguage, words: Words): void => TABLES.add(language, words);

/** Whether the strings of `locale` are here. */
export const languageLoaded = (locale?: string): boolean => TABLES.has(locale);

/** How long the UI waits for its words before it is shown in English. */
const WORDS_WAIT_MS = 3000;

/** Done once the strings of `locale` are here, or are not to be waited for any longer. */
export const wordsSettled = (locale?: string): Promise<void> => {
  let timer: ReturnType<typeof setTimeout>;
  const enough = new Promise<void>((done) => (timer = setTimeout(done, WORDS_WAIT_MS)));
  return Promise.race([loadLanguage(locale).then(() => {}), enough]).finally(() => clearTimeout(timer));
};

/**
 * The built-in strings for `locale` ("fr", "de-AT"...; English otherwise). For
 * a language that is loaded, they are English until `loadLanguage` is done.
 */
export function builtinTranslate(locale = "en"): Translate {
  return (key, vars = {}) => {
    const { language, words } = TABLES.get(locale);
    return say(words, language, key, vars) ?? key;
  };
}
