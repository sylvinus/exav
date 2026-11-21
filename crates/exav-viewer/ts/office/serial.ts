/**
 * One page of a Word document is drawn at a time. @silurus/ooxml 0.89.3 asks
 * its render worker for the page in view and the next one together, and in
 * some interleavings (WebKit, in the sandboxed frame) the answer for the first
 * is the drawing of the second: page 1 shows page 2's text. A document's
 * requests go through a queue here, so that two are never in flight.
 */

interface Drawing {
  renderPageToBitmap(...args: never[]): Promise<unknown>;
}

/** The documents' queues: each waits for the request before it, whatever came of it. */
const tails = new WeakMap<object, Promise<unknown>>();
const queued = Symbol("exav.oneRenderAtATime");

/** Makes `Document`'s `renderPageToBitmap` take one request at a time for each document; once for the class, however often it is called. */
export function oneRenderAtATime(Document: { prototype: Drawing }): void {
  const proto = Document.prototype as Drawing & { [queued]?: true };
  if (proto[queued]) return;
  proto[queued] = true;
  const original = proto.renderPageToBitmap;
  proto.renderPageToBitmap = function (this: object, ...args: never[]) {
    const mine = (tails.get(this) ?? Promise.resolve()).then(() => original.apply(this, args));
    tails.set(this, mine.catch(() => undefined));
    return mine;
  };
}
