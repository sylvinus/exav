// @vitest-environment node
// The links read from a PDF made here, through exav's engine: the module, the
// worker's script and the engine. Where each one lies on the page shown follows
// from the numbers written in the file and the page's rotation, worked out by
// hand below.
import { readFileSync } from "node:fs";

import { afterEach, describe, expect, it, vi } from "vitest";

import { MAX_LINK_AREAS, type LoadedPdf, type PageArea } from "./engine.js";
import type { FromWorker, ToWorker } from "./exav/protocol.js";

/** A PDF whose pages are `[extra page dictionary entries, annotation dictionaries]`; `{page N}` is page N's reference. */
function makePdf(pages: [string, string[]][]): Uint8Array {
  const objects: string[] = [];
  const add = (body: string) => objects.push(body);
  const pagesId = 1;
  const first = 2;
  const ref = (body: string) => body.replace(/\{page (\d+)\}/g, (_, n: string) => `${first + Number(n) - 1} 0 R`);
  add(`<< /Type /Pages /Kids [${pages.map((_, i) => `${first + i} 0 R`).join(" ")}] /Count ${pages.length} >>`);
  for (const [extra, annots] of pages) {
    add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 600 800] ${extra} /Annots [${annots.map((a) => `<< /Type /Annot /Subtype /Link /Border [0 0 0] ${ref(a)} >>`).join(" ")}] >>`);
  }
  add(`<< /Names [(sec) [${first} 0 R /XYZ 0 500 0]] >>`);
  const names = objects.length;
  add(`<< /Type /Catalog /Pages ${pagesId} 0 R /Names << /Dests ${names} 0 R >> >>`);
  let body = "%PDF-1.7\n";
  const offsets: number[] = [];
  objects.forEach((o, i) => {
    offsets.push(body.length);
    body += `${i + 1} 0 obj\n${o}\nendobj\n`;
  });
  const start = body.length;
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((x) => `${String(x).padStart(10, "0")} 00000 n \n`).join("")}`;
  body += `trailer\n<< /Size ${objects.length + 1} /Root ${objects.length} 0 R >>\nstartxref\n${start}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(body, "latin1"));
}

/** `pdf` opened by exav's engine, its worker's script run in this realm. */
async function open(pdf: Uint8Array): Promise<LoadedPdf> {
  vi.resetModules();
  const glue = await import("../../wasm/exav_viewer_pdf.js");
  glue.initSync({ module: readFileSync(new URL("../../wasm/exav_viewer_pdf_bg.wasm", import.meta.url)) });
  const worker = {
    onmessage: null as null | ((e: { data: FromWorker }) => void),
    onerror: null,
    terminate() {},
    postMessage: (data: ToWorker) => scope.onmessage!({ data }),
  };
  const scope = {
    onmessage: null as null | ((e: { data: ToWorker }) => void),
    postMessage: (data: FromWorker) => queueMicrotask(() => worker.onmessage?.({ data })),
  };
  vi.stubGlobal("self", scope);
  await import("./exav/exav.worker.js");
  const { createPdfEngine } = await import("./exav/open.js");
  return createPdfEngine({ createWorker: () => worker as unknown as Worker }).open({ data: pdf });
}

afterEach(() => vi.unstubAllGlobals());

const close = (actual: PageArea, want: [number, number, number, number]) => {
  expect(actual.x).toBeCloseTo(want[0], 6);
  expect(actual.y).toBeCloseTo(want[1], 6);
  expect(actual.width).toBeCloseTo(want[2], 6);
  expect(actual.height).toBeCloseTo(want[3], 6);
};

describe("a page's links", () => {
  it("are the http(s) addresses, the named moves and the destinations, each where it lies on the page", async () => {
    const doc = await open(
      makePdf([
        [
          "",
          [
            "/Rect [100 700 300 720] /A << /S /URI /URI (https://example.com/a) >>",
            "/Rect [100 650 300 670] /A << /S /URI /URI (javascript:alert\\(1\\)) >>",
            "/Rect [100 600 300 620] /A << /S /URI /URI (mailto:someone@example.com) >>",
            "/Rect [100 550 300 570] /A << /S /Named /N /NextPage >>",
            // Two lines: one area each, not the rectangle around both.
            "/Rect [50 300 550 340] /QuadPoints [50 340 550 340 50 320 550 320 50 320 200 320 50 300 200 300] /Dest [{page 2} /XYZ 0 800 0]",
            "/Rect [100 200 300 220] /Dest (sec)",
            // Partly off the page: what is on it.
            "/Rect [500 -10 700 10] /A << /S /URI /URI (https://example.com/edge) >>",
            // Nothing to click.
            "/Rect [100 100 100 120] /A << /S /URI /URI (https://example.com/empty) >>",
          ],
        ],
        ["", []],
      ]),
    );
    const links = await doc.links(1);
    // The page is 600 x 800 points; y counts up from the bottom in the file, down from the top on screen.
    expect(links.map((l) => ("url" in l ? l.url : "dest" in l ? "dest" : l.action))).toEqual(["https://example.com/a", "mailto:someone@example.com", "next", "dest", "dest", "https://example.com/edge"]);
    expect(links.map((l) => l.areas.length)).toEqual([1, 1, 1, 2, 1, 1]);
    const places = await Promise.all(links.flatMap((l) => ("dest" in l ? [doc.destination(l.dest)] : [])));
    expect(places).toEqual([
      { pageNumber: 2, offset: 0 },
      { pageNumber: 1, offset: 0.375 },
    ]);
    // Not an id handed out: the name the file gives its destination, say.
    expect(await doc.destination("sec")).toBeNull();
    close(links[0]!.areas[0]!, [100 / 600, 80 / 800, 200 / 600, 20 / 800]);
    close(links[3]!.areas[0]!, [50 / 600, 460 / 800, 500 / 600, 20 / 800]);
    close(links[3]!.areas[1]!, [50 / 600, 480 / 800, 150 / 600, 20 / 800]);
    close(links[4]!.areas[0]!, [100 / 600, 580 / 800, 200 / 600, 20 / 800]);
    close(links[5]!.areas[0]!, [500 / 600, 790 / 800, 100 / 600, 10 / 800]);
    doc.destroy();
  });

  it("follow the page's rotation", async () => {
    // Turned a quarter clockwise, the page shows 800 x 600: its bottom-left
    // corner is now the top-left one, its bottom edge runs down the left.
    const doc = await open(makePdf([["/Rotate 90", ["/Rect [0 0 100 50] /A << /S /URI /URI (https://example.com/b) >>"]]]));
    const [link] = await doc.links(1);
    close(link!.areas[0]!, [0, 0, 50 / 800, 100 / 600]);
    doc.destroy();
  });

  it(`hold at most ${MAX_LINK_AREAS} areas`, async () => {
    const many = Array.from({ length: MAX_LINK_AREAS + 5 }, (_, i) => `/Rect [${i % 500} ${i % 700} ${(i % 500) + 10} ${(i % 700) + 10}] /A << /S /URI /URI (https://example.com/${i}) >>`);
    const doc = await open(makePdf([["", many]]));
    const links = await doc.links(1);
    expect(links.length).toBe(MAX_LINK_AREAS);
    expect(links.at(-1)).toMatchObject({ url: `https://example.com/${MAX_LINK_AREAS - 1}` });
    doc.destroy();
  });
});
