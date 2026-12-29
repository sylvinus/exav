/**
 * The words several modules share, each written once. The types in types.ts
 * (`BuiltinErrorCode`, `LoadStep`, `RegionSpace`) are derived from these
 * tables; a reader that must name every member (a message table, a switch)
 * is typed over the type, so a member added here and not handled there fails
 * the type check.
 */

/**
 * The error codes the built-in plugins report (`ViewerError.code`); a plugin
 * of the host may use its own. The wording of each is `error_<code>` in the
 * messages ("error" for `pdf`), and the sandboxed frame passes exactly these.
 */
export const ERROR_CODES = [
  "pdf",
  "pdf_engine",
  "image",
  "image_no_preview",
  "drawing",
  "drawing_version",
  "office",
  "needs_converter",
  "media",
  "model",
  "archive",
  "text",
  "text_binary",
  "damaged",
  "wrong_type",
  "too_large",
  "too_compressed",
  "too_many_entries",
  "file",
] as const;

export const isErrorCode = (v: unknown): v is (typeof ERROR_CODES)[number] => typeof v === "string" && (ERROR_CODES as readonly string[]).includes(v);

/**
 * What a load is doing, in the order the steps come: the file's bytes
 * arrive, the engine's code and data arrive (an external converter's, tens
 * of MB), the engine starts, the document is read, it is converted to what
 * is shown, what is shown is drawn.
 */
export const LOAD_STEPS = ["file", "engine", "start", "read", "convert", "render"] as const;

/** Why an archive's member is not shown; the message of each is under the same key. */
export const ARCHIVE_REFUSALS = ["archive_no_reader", "archive_failed_member", "archive_member_encrypted", "archive_member_unsupported"] as const;

/** Why a file inside a PDF is not shown or saved; the message of each is under the same key. */
export const ATTACHMENT_FAILURES = ["archive_no_reader", "archive_failed_member", "attachment_too_big"] as const;

/** The coordinate spaces of a picture's region (`RegionSpace`, documented in types.ts). */
export const REGION_SPACES = ["page", "pixels", "drawing", "camera", "frame"] as const;
