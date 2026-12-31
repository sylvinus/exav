// The worker of one document drawn by exav's PDF module.
import init, * as pdf from "../../../wasm/exav_viewer_pdf.js";

import { createGlyphDrawer, giveGlyphs, type DrawGlyph } from "./glyphs.js";
import type { FromWorker, ToWorker } from "./protocol.js";
import { createScheduler, isTrap, type Scheduler } from "./scheduler.js";

const scope = self as unknown as {
  postMessage(message: FromWorker, transfer?: Transferable[]): void;
  onmessage: ((event: MessageEvent<ToWorker>) => void) | null;
};

// A message to itself runs after those already waiting.
const channel = new MessageChannel();
let next: (() => void) | null = null;
channel.port1.onmessage = () => {
  const step = next;
  next = null;
  step?.();
};

const loading = init().then(
  () => {
    scope.postMessage({ type: "loaded" });
    return true;
  },
  (error: unknown) => {
    scope.postMessage({ type: "unavailable", message: String(error) });
    return false;
  },
);

let scheduler: Scheduler | null = null;
/** The jobs that read a page's text. */
const reading = new Set<number>();

let drawGlyph: DrawGlyph | null | undefined;

function drawGlyphs(glyphs: Uint32Array): void {
  let given = 0;
  try {
    if (drawGlyph === undefined) drawGlyph = createGlyphDrawer();
    given = giveGlyphs(pdf, glyphs, drawGlyph);
  } catch (error) {
    // The characters stay boxes, which is said.
    console.warn("pdf: could not draw glyphs with the device's fonts", error);
  }
  scope.postMessage({ type: "glyphs-given", given });
}

/** How the document is being opened, until it is; the password, while it is being tried. */
let attempt: ((password?: string) => string | undefined) | null = null;
let secret: string | undefined;

/** Opens the file, or says what else of one in parts has to be read first, or that it needs a password. */
function openDocument(): void {
  try {
    const json = attempt!(secret);
    if (json === undefined) {
      const ranges = pdf.missing();
      scope.postMessage({ type: "need", id: null, ranges }, [ranges.buffer]);
      return;
    }
    attempt = null;
    secret = undefined;
    const opened = JSON.parse(json) as { pages: number; warnings: string[] };
    const sizes = new Float64Array(opened.pages * 2);
    for (let page = 0; page < opened.pages; page++) sizes.set(pdf.pageSize(page), page * 2);
    scheduler = createScheduler(pdf, {
      post(message, transfer) {
        const read = (message.type === "done" || message.type === "failed") && reading.delete(message.id);
        // Said with the answer, so that it is asked again with the files.
        if (message.type === "done" && read) {
          const lacked = pdf.textLacked();
          if (lacked) message.files = lacked.split("\n");
        }
        scope.postMessage(message, transfer);
      },
      defer(step) {
        next = step;
        channel.port2.postMessage(null);
      },
    });
    scope.postMessage({ type: "opened", pages: opened.pages, sizes, warnings: opened.warnings }, [sizes.buffer]);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message === "password" || message === "wrong-password") {
      secret = undefined;
      scope.postMessage({ type: "password", wrong: message === "wrong-password" });
    } else if (message === "whole") scope.postMessage({ type: "whole" });
    else scope.postMessage(isTrap(error) ? { type: "trapped", id: null, message } : { type: "open-failed", message });
  }
}

// `open` comes first; jobs follow the answer to it.
scope.onmessage = (event) => {
  const m = event.data;
  void loading.then((ready) => {
    if (!ready) return;
    // Before the document is made: it keeps what it was told.
    if ((m.type === "open" || m.type === "open-ranged") && m.comments === false) pdf.showNotes(false);
    if ((m.type === "open" || m.type === "open-ranged") && m.keepPictures !== undefined) pdf.keepPictures(m.keepPictures);
    if (m.type === "open") {
      // Each attempt copies the bytes into the module.
      attempt = (password) => pdf.open(new Uint8Array(m.data), password);
      openDocument();
    } else if (m.type === "open-ranged") {
      attempt = (password) => pdf.openStep(password);
      pdf.openRanged(m.size);
    } else if (m.type === "password") {
      secret = m.password;
      openDocument();
    }
    else if (m.type === "office-fonts") return; // The Office workers' alone.
    else if (m.type === "feed") pdf.feed(m.offset, new Uint8Array(m.data));
    else if (m.type === "set-fonts") {
      if (!pdf.setFonts(new Uint8Array(m.latin), m.package && new Uint8Array(m.package))) console.warn("pdf: the fonts' index was not read whole");
    } else if (m.type === "add-font") pdf.addFont(m.name, new Uint8Array(m.data));
    else if (m.type === "apply-fonts") scheduler?.applyFonts();
    else if (m.type === "set-layers") pdf.setLayers(m.off);
    else if (m.type === "forget") scheduler?.forget(m.page);
    else if (m.type === "draw-glyphs") drawGlyphs(m.glyphs);
    else if (m.type === "ready" && m.id === null) openDocument();
    else if (m.type === "ready") scheduler?.ready(m.id!);
    else if (m.type === "cancel") {
      reading.delete(m.id);
      scheduler?.cancel(m.id);
    } else if (m.type === "rank") scheduler?.setRank(m.id, m.rank);
    else {
      if (m.type === "text" || m.type === "find") reading.add(m.id);
      scheduler?.add(m);
    }
  }).catch((error: unknown) => {
    // Jobs say their own: this is a message no answer is waited for.
    if (!isTrap(error)) throw error;
    scope.postMessage({ type: "trapped", id: null, message: error.message });
  });
};
