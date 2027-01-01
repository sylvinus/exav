/** The comments of a page of a Word file, from what the module says of them. */
import type { CommentReply, DocumentComment } from "../../core/types.js";
import { areaOf, plain, when } from "../../comments/comments.js";

interface SaidData {
  author: string;
  date: string;
  text: string;
}

/** A comment as the module's `comments` gives it (`src/office.rs`). */
export interface CommentData extends SaidData {
  resolved?: true;
  /** `[x, y, width, height]`, in points of the page. */
  area?: number[];
  replies: SaidData[];
}

const said = (s: SaidData): CommentReply => ({ author: plain(s.author), date: when(s.date), text: plain(s.text) });

/** Those of page `page` (1-based). */
export function pageComments(page: number, data: readonly CommentData[], size: { width: number; height: number }): DocumentComment[] {
  return data.map((c, i) => ({
    id: `${page}.${i}`,
    page,
    type: "Comment",
    ...said(c),
    ...(c.resolved && { resolved: true as const }),
    area: areaOf(c.area, size),
    replies: c.replies.map(said),
  }));
}
