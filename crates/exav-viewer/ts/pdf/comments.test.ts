import { describe, expect, it } from "vitest";

import type { NoteData } from "./exav/protocol.js";
import { pageComments } from "./comments.js";

const size = { width: 200, height: 100 };
const data = (d: Partial<NoteData>): NoteData => ({ type: "Text", area: [20, 10, 20, 10], ...d }) as NoteData;

describe("the comments of a page", () => {
  it("hang the replies under their comment, the oldest first, and leave out what is grouped or hidden", () => {
    const comments = pageComments(
      3,
      [
        data({ id: "a", author: "A", contents: "first\r\nsecond\u202E", date: "2026-01-02T00:00:00Z" }),
        data({ id: "c", replyTo: "b", contents: "to the reply", date: "2026-01-04T00:00:00Z" }),
        data({ id: "b", replyTo: "a", contents: "reply", date: "2026-01-03T00:00:00Z" }),
        data({ id: "g", replyTo: "a", grouped: true, contents: "grouped" }),
        data({ id: "h", hidden: true, contents: "of a layer that is off" }),
        data({ replyTo: "h", contents: "to one that is hidden" }),
      ],
      size,
    );
    expect(comments).toHaveLength(1);
    expect(comments[0]).toMatchObject({ id: "3.0", page: 3, author: "A", text: "first\nsecond\uFFFD", area: { x: 0.1, y: 0.1, width: expect.closeTo(0.1), height: expect.closeTo(0.1) } });
    expect(comments[0]!.replies.map((r) => r.text)).toEqual(["reply", "to the reply"]);
  });

  it("hang a reply to a grouped annotation under the comment of the group", () => {
    const comments = pageComments(1, [data({ id: "a", contents: "comment" }), data({ id: "g", replyTo: "a", grouped: true }), data({ replyTo: "g", contents: "reply" })], size);
    expect(comments.map((n) => n.replies.map((r) => r.text))).toEqual([["reply"]]);
  });

  it("open a sticky note always, a markup with text, and other types with replies", () => {
    const types = (list: NoteData[]) => pageComments(1, list, size).map((n) => n.type);
    expect(types([data({ type: "Text" }), data({ type: "Highlight" }), data({ type: "Highlight", contents: "why" })])).toEqual(["Text", "Highlight"]);
    expect(types([data({ type: "FreeText", contents: "shown on the page" })])).toEqual([]);
    expect(types([data({ type: "FreeText", id: "f" }), data({ replyTo: "f", contents: "reply" })])).toEqual(["FreeText"]);
  });

  it("end where comments reply to each other", () => {
    expect(() => pageComments(1, [data({ id: "a", replyTo: "b" }), data({ id: "b", replyTo: "a" })], size)).not.toThrow();
  });
});
