import { languageDirection } from "../core/languages.js";
import { fetchNeeds } from "../core/prefetch.js";
import { saveFile } from "../core/save.js";
import { createSourceReader } from "../core/source.js";
import { writable } from "../core/store.js";
import type { ArchiveController, ArchiveMember, Controllers, RenderContext, Renderer, RendererHandle, Session, ViewerFile, Warning } from "../core/types.js";
import { textWorker } from "../text/engine.js";
import { renderer as textRenderer } from "../text/renderer.js";
import { invoiceWorker, readInvoice } from "./engine.js";
import type { InvoiceOptions } from "./index.js";
import { drawPage, packedSize } from "./page.js";
import type { Invoice, PackedFile, Section } from "./types.js";
import { words, type Say } from "./words.js";

const MAX_BYTES = 32 * 1024 * 1024;
const MAX_MEMORY_BYTES = 512 * 1024 * 1024;
const TIMEOUT_MS = 30_000;

/** The files of every section, in the page's order. */
export function packedFiles(sections: readonly Section[]): PackedFile[] {
  return sections.flatMap((s) => [...s.f, ...packedFiles(s.s)]);
}

function unpack(data: string): Uint8Array {
  const binary = atob(data);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function element(className: string, tag = "div"): HTMLElement {
  const e = document.createElement(tag);
  e.className = `exav-viewer-invoice-${className}`;
  return e;
}

/** The reader, and the text viewer's for the XML. */
export const prefetch = () => fetchNeeds({ workers: [invoiceWorker, textWorker] });

export const renderer: Renderer<InvoiceOptions> = {
  async mount(host, ctx) {
    ctx.status({ phase: "loading" });
    const o = ctx.options;
    const maxBytes = o.maxBytes ?? MAX_BYTES;
    const blob = await ctx.source.blob();
    let data: Invoice | null = null;
    // Of a signed envelope, what it holds: the XML that is shown.
    let content: Uint8Array | undefined;
    if (!maxBytes || blob.size <= maxBytes) {
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
      try {
        ({ data, content } = await readInvoice({ bytes, maxBytes, maxMemoryBytes: o.maxMemoryBytes ?? MAX_MEMORY_BYTES }, o.timeoutMs ?? TIMEOUT_MS, ctx.signal));
      } catch (error) {
        if (ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
        console.warn("invoice: not read", error);
      }
    }
    if (ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
    if (!content) return show(host, ctx, data);
    const inner = createSourceReader({ bytes: content }, ctx.signal);
    const handle = await show(host, { ...ctx, source: inner }, data);
    return {
      ...handle,
      destroy() {
        handle.destroy();
        inner.dispose();
      },
    };
  },
};

/** `data` null: the reader failed, and the XML is all there is. */
async function show(host: HTMLElement, ctx: RenderContext<InvoiceOptions>, data: Invoice | null): Promise<RendererHandle> {
  let say: Say = words();
  const root = element("root");
  const page = element("scroller");
  page.tabIndex = 0;
  const xml = element("xml");
  xml.hidden = true;
  const bar = element("bar");
  const back = document.createElement("button");
  back.type = "button";
  back.className = "exav-viewer-invoice-button";
  const message = element("message", "p");
  message.setAttribute("role", "status");
  const source = element("source");
  source.dir = "ltr";
  bar.append(back, message);
  xml.append(bar, source);
  root.append(page, xml);
  host.append(root);

  const warnings = writable<readonly Warning[]>([]);
  const members: ArchiveMember[] = data
    ? packedFiles(data.sections).map((f, index) => ({ index, name: f.n, uncompressedSize: packedSize(f.d), encrypted: false }))
    : [];
  let text: RendererHandle | null = null;
  let textStops: (() => void)[] = [];
  let nested: { session: Session; surface: HTMLElement } | null = null;
  let later: (() => boolean)[] = [];
  let timer: ReturnType<typeof setTimeout> | undefined;
  let destroyed = false;

  const controllers: Controllers = {
    warnings,
    page: {
      localize(t, locale) {
        say = words(t, locale);
        root.dir = languageDirection(locale);
        label();
        draw();
      },
    },
  };

  const label = () => {
    back.textContent = say("show_page");
    back.hidden = !data;
    message.textContent = data ? "" : say("unreadable");
  };

  const rest = () => {
    timer = undefined;
    if (destroyed) return;
    const next = later[0];
    if (!next) return;
    if (!next()) later.shift();
    timer = setTimeout(rest, 0);
  };

  const draw = () => {
    if (!data) return;
    if (timer !== undefined) clearTimeout(timer);
    later = drawPage(page, data, say, {
      showXml: () =>
        void showXml().catch((error) => {
          if (destroyed) return;
          console.warn("invoice: the XML could not be shown", error);
          source.replaceChildren();
          message.textContent = say("file_unreadable");
        }),
      openPacked: (file, button) => void openPacked(file, button),
      savePacked: ctx.options.save === false ? null : savePacked,
    });
    if (later.length) timer = setTimeout(rest, 0);
  };

  /** The XML as the text viewer shows a `.xml` file, built when first asked for. */
  const showXml = async () => {
    page.hidden = true;
    xml.hidden = false;
    if (data) back.focus();
    if (text) return;
    // What was said of a try that failed.
    label();
    const handle = await textRenderer.mount(source, {
      ...ctx,
      options: {},
      // Its kind is told by the name.
      file: { ...ctx.file, name: `${ctx.file.name}.xml`, path: `${ctx.file.path ?? ctx.file.name}.xml`, highlights: undefined },
      status: (s) => {
        if (s.phase === "error") message.textContent = say("file_unreadable");
      },
      controllers: () => {},
    });
    if (destroyed || text) return handle.destroy();
    text = handle;
    const theirs = handle.controllers.warnings;
    if (theirs) {
      const own = () => warnings.set(theirs.get());
      own();
      textStops.push(theirs.subscribe(own));
    }
  };

  back.addEventListener("click", () => {
    xml.hidden = true;
    page.hidden = false;
    page.focus();
  });

  const close = () => {
    if (!nested) return;
    const { session, surface } = nested;
    nested = null;
    // Before the session goes: the UI stops following it.
    ctx.controllers(controllers);
    session.destroy();
    surface.remove();
    page.hidden = false;
  };

  /** What went wrong with a packed file, said under it; the last such line goes. */
  const failAt = (button: HTMLButtonElement) => {
    button.parentElement?.querySelector("[role=alert]")?.remove();
    return (key: string) => {
      const p = element("warning", "p");
      p.setAttribute("role", "alert");
      p.textContent = say(key);
      button.parentElement?.append(p);
    };
  };
  const nameOf = (packed: PackedFile, index: number) => packed.n || `attachment-${index + 1}`;

  const savePacked = (packed: PackedFile, button: HTMLButtonElement) => {
    const fail = failAt(button);
    try {
      saveFile(nameOf(packed, packedFiles(data!.sections).indexOf(packed)), unpack(packed.d));
    } catch (error) {
      console.warn("invoice: attachment not saved", error);
      fail("file_unreadable");
    }
  };

  let opening = false;
  const openPacked = async (packed: PackedFile, button: HTMLButtonElement) => {
    if (opening || nested) return;
    opening = true;
    const index = packedFiles(data!.sections).indexOf(packed);
    const fail = failAt(button);
    try {
      const bytes = unpack(packed.d);
      const name = nameOf(packed, index);
      const format = await ctx.detector.detectBytes(name, bytes, bytes.length, ctx.signal);
      if (destroyed) return;
      if (!format) return fail("no_reader");
      const file: ViewerFile = { id: `${ctx.file.id}:${index}`, name, path: name, format, source: { bytes } };
      const surface = document.createElement("div");
      surface.className = "exav-viewer-archive-member";
      surface.dir = "ltr";
      root.append(surface);
      page.hidden = true;
      const session = ctx.mountNested(surface, file);
      nested = { session, surface };
      const member = members[index]!;
      const state: ReturnType<ArchiveController["get"]> = { members, opening: null, opened: { member, file, session }, refused: null, of: "invoice" };
      const archive: ArchiveController = {
        ...writable(state),
        open: async () => {},
        back: () => {
          close();
          button.focus();
        },
      };
      ctx.controllers({ ...controllers, archive });
    } catch (error) {
      console.warn("invoice: attachment not read", error);
      if (!destroyed) fail("file_unreadable");
    } finally {
      opening = false;
    }
  };

  label();
  if (data) draw();
  else await showXml();
  ctx.status({ phase: "ready" });
  return {
    controllers,
    resize() {
      nested?.session.resize();
      text?.resize?.();
    },
    destroy() {
      destroyed = true;
      if (timer !== undefined) clearTimeout(timer);
      for (const stop of textStops) stop();
      textStops = [];
      text?.destroy();
      nested?.session.destroy();
      nested = null;
      root.remove();
    },
  };
}
