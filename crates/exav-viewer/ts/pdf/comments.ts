/** The comments of a page of a PDF: its annotations put together, each with its replies. */
import { shownName } from "../core/names.js";
import type { DocumentComment, CommentReply } from "../core/types.js";
import { areaOf, plain, when } from "../comments/comments.js";
import type { NoteData } from "./exav/protocol.js";

/** The types whose text is read in their box; a FreeText shows its own text on the page. */
const WITH_BOX = new Set(["Text", "Highlight", "Underline", "Squiggly", "StrikeOut", "Stamp", "Ink", "Square", "Circle", "Polygon", "PolyLine", "Line", "Caret", "FileAttachment"]);

/**
 * The comments of page `page` (1-based) from its annotations, each with the
 * replies to it under it, the oldest first. A hidden one takes its replies with it.
 */
export function pageComments(page: number, data: readonly NoteData[], size: { width: number; height: number }): DocumentComment[] {
  const byId = new Map(data.flatMap((d) => (d.id ? [[d.id, d] as const] : [])));
  const roots = new Map<NoteData, NoteData>();
  /** The comment a reply hangs under, or itself. Each chain is walked once, however long the file makes it. */
  const rootOf = (d: NoteData) => {
    const path = new Set<NoteData>();
    let at = d;
    while (!roots.has(at) && !path.has(at)) {
      path.add(at);
      const up = at.replyTo ? byId.get(at.replyTo) : undefined;
      // In a loop of replies, the last one met before it closes is the comment.
      if (!up || path.has(up)) break;
      at = up;
    }
    const root = roots.get(at) ?? at;
    for (const member of path) roots.set(member, root);
    return root;
  };
  const replies = new Map<NoteData, NoteData[]>();
  for (const d of data) {
    const root = rootOf(d);
    // A grouped annotation is part of its comment, whose text is its own.
    if (root === d || d.grouped || d.hidden) continue;
    const list = replies.get(root);
    if (list) list.push(d);
    else replies.set(root, [d]);
  }
  const out: DocumentComment[] = [];
  for (const d of data) {
    if (d.hidden || rootOf(d) !== d) continue;
    const answers = replies.get(d) ?? [];
    const text = plain(d.contents);
    const file = d.attachment ? shownName(d.attachment.name) : undefined;
    const opens = WITH_BOX.has(d.type) ? d.type === "Text" || !!file || text !== "" || answers.length > 0 : answers.length > 0;
    if (!opens) continue;
    const dated = answers.every((r) => when(r.date));
    const ordered = dated ? [...answers].sort((a, b) => Date.parse(a.date!) - Date.parse(b.date!)) : answers;
    out.push({
      id: `${page}.${out.length}`,
      page,
      type: d.type,
      author: plain(d.author),
      date: when(d.date),
      text,
      ...(file !== undefined && { file }),
      area: areaOf(d.area, size),
      replies: ordered.map((r): CommentReply => ({ author: plain(r.author), date: when(r.date), text: plain(r.contents) || plain(r.state) })),
    });
  }
  return out;
}
