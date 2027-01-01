/**
 * The main thread's side of a document's worker.
 *
 * Closing ends the worker, which may be busy in a tile: it is never asked. A
 * trap ends it too; the document is then opened again in a new one, what was
 * waiting is asked again, and a page that has trapped twice is given up.
 *
 * A file in parts is read as the worker asks. One it cannot read so is read
 * whole and opened again in a new worker.
 *
 * The password of an encrypted document is passed to the worker and not kept:
 * such a document cannot be opened again in a new worker once it had opened,
 * and is then lost.
 */
import { readWhole } from "../../core/source.js";
import { timeLimit } from "../../core/time-limit.js";
import type { ByteRanges } from "../../core/types.js";
import { PdfEngineError, type AskPassword } from "../engine.js";
import type { FontStore } from "./fonts.js";
import { STANDARD_FONTS } from "./standard-fonts.js";
import { RANKS, type Answer, type FromWorker, type Job, type OfficeFont, type OfficeOpen, type Rank, type ToWorker } from "./protocol.js";
import { createFetches, type Fetches } from "./ranges.js";

export type Tile = Extract<FromWorker, { type: "tile" }>;

export type Result =
  | { dead: false; tiles: Tile[]; value?: Answer }
  /** The page trapped twice. */
  | { dead: true };

export interface Opened {
  pages: number;
  sizes: Float64Array;
  warnings: string[];
  complete?: boolean;
  early?: "exact" | "near";
  speakerNotes?: string[];
  comments?: "all" | "cut";
}

/** How an Office file's worker differs from a PDF's. */
export interface OfficeHooks {
  open: OfficeOpen;
  /** The fonts for what the module said it needs. */
  supply(needs: string): Promise<OfficeFont[]>;
  /** A worker that says nothing for this long while something is asked is ended, and the document with it. 0: no limit. */
  timeoutMs: number;
}

/** A `Job` without the id, which the session gives. */
export type NewJob = Job extends infer J ? (J extends Job ? Omit<J, "id"> : never) : never;

export interface Session {
  opened: Promise<Opened>;
  request(job: NewJob): { id: number; done: Promise<Result> };
  cancel(id: number): void;
  setRank(id: number, rank: Rank): void;
  /** `page` (from 0) is shown no more. */
  forget(page: number): void;
  /** The layers off in what is asked from here on, ids separated by commas. */
  setLayers(off: string): void;
  /** Counts the times the worker was given other fonts. */
  fontsVersion(): number;
  /** `fontsVersion` once what pages have asked for so far is fetched and given. */
  fontsSettled(): Promise<number>;
  destroy(): void;
}

/** Workers that may die with no page to blame before the document is given up. */
const MAX_CRASHES = 2;

interface Pending {
  job: Job;
  /** How many font files the worker had when it was last asked. */
  had: number;
  tiles: Tile[];
  resolve(result: Result): void;
  reject(error: Error): void;
}

const aborted = () => new DOMException("aborted", "AbortError");

/** The id opening waits under; jobs are counted from 1. */
const OPENING = 0;

/**
 * `source` as bytes is detached. `onLost` hears once when the document can no
 * longer be read after it had opened, `onWhole` when a file in parts had to be
 * read whole.
 */
export function createSession(
  start: () => Worker,
  source: Uint8Array | ByteRanges,
  onLost: (error: Error) => void = () => {},
  onWhole: () => void = () => {},
  fonts?: FontStore,
  askPassword?: AskPassword,
  comments = true,
  keepPictures?: number,
  office?: OfficeHooks,
): Session {
  const told = { ...(!comments && { comments: false as const }), ...(keepPictures !== undefined && { keepPictures }) };
  /** The document asked for a password, which a new worker would not have. */
  let locked = false;
  const lost = "the document needs its password again";
  /** What a new worker is given after a trap, for a file that is all here. */
  let bytes: Blob | null = null;
  /** The file in parts, while it is read so. */
  let parts: ByteRanges | null = null;
  let fetches: Fetches | null = null;
  const reading = new AbortController();
  const pending = new Map<number, Pending>();
  const traps = new Map<string, number>();
  const dead = new Set<number>();
  let crashes = 0;
  let worker: Worker | null = null;
  let loaded = false;
  let ready = false;
  let ended: Error | null = null;
  let next = 1;
  let settled = false;
  /** The layers off, once chosen: a new worker is told again. */
  let layersOff: string | null = null;
  let resolveOpened!: (o: Opened) => void;
  let rejectOpened!: (e: Error) => void;
  const opened = new Promise<Opened>((resolve, reject) => {
    resolveOpened = resolve;
    rejectOpened = reject;
  });
  opened.catch(() => {});

  const post = (message: ToWorker, transfer: Transferable[] = []) => worker?.postMessage(message, transfer);

  // ── the time limit of an Office file ──
  let unwatch = () => {};
  /** Waiting for a password or for fonts is not the worker's time. */
  let held = false;
  const watch = () => {
    unwatch();
    unwatch = () => {};
    if (!office || ended || held || (settled && !pending.size)) return;
    unwatch = timeLimit(office.timeoutMs, () => end(new Error(`no answer within ${office.timeoutMs} ms`)));
  };

  // ── fonts ──
  /** The package's index, once asked for; what was given is given again to a new worker. */
  let index: Uint8Array | null | undefined;
  const given = new Map<string, Uint8Array>();
  let version = 0;
  let fetching: Promise<void> = Promise.resolve();

  const ask = (p: Pending) => {
    p.had = given.size;
    post(p.job);
  };

  /** The characters the worker was asked to draw with the device's fonts, since it was given its index. */
  const asked = new Set<string>();
  let answer: ((given: number) => void) | null = null;

  const answered = (given: number) => {
    answer?.(given);
    answer = null;
  };

  /** Has the worker draw those of `glyphs` not asked for yet; how many it could. */
  const drawGlyphs = (glyphs: Uint32Array): Promise<number> => {
    const fresh: number[] = [];
    for (let i = 0; i + 2 < glyphs.length; i += 3) {
      const key = `${glyphs[i]} ${glyphs[i + 1]} ${glyphs[i + 2]}`;
      if (asked.has(key)) continue;
      asked.add(key);
      fresh.push(glyphs[i]!, glyphs[i + 1]!, glyphs[i + 2]!);
    }
    if (!fresh.length || !worker) return Promise.resolve(0);
    const list = Uint32Array.from(fresh);
    return new Promise((resolve) => {
      answer = resolve;
      post({ type: "draw-glyphs", glyphs: list }, [list.buffer]);
    });
  };

  const sendIndex = () => {
    // A new set of fonts holds no glyph.
    asked.clear();
    const latin = fonts!.latin.slice().buffer as ArrayBuffer;
    const pack = index ? (index.slice().buffer as ArrayBuffer) : null;
    post({ type: "set-fonts", latin, package: pack }, pack ? [latin, pack] : [latin]);
  };

  const sendFont = (name: string, bytes: Uint8Array) => {
    const data = bytes.slice().buffer as ArrayBuffer;
    post({ type: "add-font", name, data }, [data]);
  };

  const apply = () => {
    version++;
    post({ type: "apply-fonts" });
  };

  /** A page lacks characters from the files `wanted`, and `glyphs` that no file has. */
  const provide = async (wanted: string[], glyphs: Uint32Array) => {
    // The package's index comes first: its files are preferred to the Latin ones.
    // Not for the standard fonts alone, which it has no part in.
    if (fonts!.hasPackage && index === undefined && (glyphs.length > 0 || !wanted.every((name) => STANDARD_FONTS.has(name)))) {
      index = await fonts!.index();
      if (ended) return;
      if (index) {
        sendIndex();
        for (const [name, bytes] of given) sendFont(name, bytes);
        return apply();
      }
    }
    const names = wanted.filter((name) => !given.has(name));
    const files = await Promise.all(names.map((name) => fonts!.file(name)));
    if (ended) return;
    names.forEach((name, i) => {
      given.set(name, files[i]!);
      sendFont(name, files[i]!);
    });
    const drawn = await drawGlyphs(glyphs);
    if (!ended && (names.length || drawn)) apply();
  };

  /** A text was read without the files (CMaps, standard fonts) it needs. */
  const provideFiles = async (wanted: string[]) => {
    const names = wanted.filter((name) => !given.has(name));
    const files = await Promise.all(names.map((name) => fonts!.file(name)));
    if (ended) return;
    names.forEach((name, i) => {
      given.set(name, files[i]!);
      sendFont(name, files[i]!);
    });
    if (names.length) apply();
  };

  const stop = () => {
    worker?.terminate();
    worker = null;
    loaded = ready = false;
    answered(0);
  };

  const end = (error: Error) => {
    if (ended) return;
    ended = error;
    unwatch();
    reading.abort();
    fetches?.reset();
    stop();
    for (const p of pending.values()) {
      p.reject(error);
    }
    pending.clear();
    if (settled) {
      if (error.name !== "AbortError") onLost(error);
    } else {
      settled = true;
      rejectOpened(error);
    }
  };

  const giveUp = (page: number) => {
    dead.add(page);
    for (const [id, p] of pending) {
      if (p.job.page !== page) continue;
      pending.delete(id);
      p.resolve({ dead: true });
    }
  };

  const trap = (id: number | null, message: string) => {
    // The first opening is not tried twice.
    if (!settled) return end(new Error(message));
    if (locked) return end(new Error(`${lost}: ${message}`));
    const job = id === null ? undefined : pending.get(id)?.job;
    if (!job) {
      if (++crashes > MAX_CRASHES) return end(new Error(message));
    } else {
      const key = job.page < 0 ? job.type : String(job.page);
      const count = (traps.get(key) ?? 0) + 1;
      traps.set(key, count);
      if (count >= 2) {
        if (job.page >= 0) giveUp(job.page);
        else {
          const p = pending.get(job.id)!;
          pending.delete(job.id);
          p.reject(new Error(message));
        }
      }
    }
    stop();
    void launch();
  };

  const receive = (m: FromWorker) => {
    switch (m.type) {
      case "loaded":
        loaded = true;
        break;
      case "unavailable":
        end(new PdfEngineError(m.message));
        break;
      case "open-failed":
        end(new Error(m.message));
        break;
      case "password": {
        locked = true;
        if (!askPassword) {
          end(new Error("the document needs a password"));
          break;
        }
        const asking = worker;
        held = true;
        askPassword(m.wrong).then(
          (password) => {
            held = false;
            // The worker that asked may be gone: its successor asks again.
            if (worker === asking) post({ type: "password", password });
            watch();
          },
          (error) => end(error as Error),
        );
        break;
      }
      case "wants": {
        const asking = worker;
        held = true;
        office!.supply(m.needs).then(
          (fonts) => {
            held = false;
            // Copies go: a face may be asked for again.
            if (worker === asking) post({ type: "office-fonts", fonts });
            watch();
          },
          (error) => end(error as Error),
        );
        break;
      }
      case "opened":
        ready = true;
        if (!settled) {
          settled = true;
          resolveOpened(m);
        }
        if (layersOff !== null) post({ type: "set-layers", off: layersOff });
        for (const p of pending.values()) ask(p);
        break;
      case "fonts":
        if (fonts) fetching = fetching.then(() => provide(m.wanted, m.glyphs)).catch((error) => console.warn("pdf: could not give the fonts", error));
        break;
      case "glyphs-given":
        answered(m.given);
        break;
      case "tile":
        pending.get(m.id)?.tiles.push(m);
        break;
      case "done": {
        const p = pending.get(m.id);
        if (!p) break;
        // Asked again while it names a file not given when it was asked. A font
        // that stands in for one not there may name its CMap only on the next
        // reading.
        const lacked = m.files;
        if (fonts && lacked && (p.had < given.size || lacked.some((name) => !given.has(name)))) {
          fetching = fetching
            .then(() => provideFiles(lacked))
            .catch((error) => console.warn("pdf: could not give the files", error))
            .then(() => {
              if (ready && pending.get(m.id) === p) ask(p);
            });
          break;
        }
        pending.delete(m.id);
        p.resolve({ dead: false, tiles: p.tiles, value: m.value });
        break;
      }
      case "failed": {
        const p = pending.get(m.id);
        if (!p) break;
        pending.delete(m.id);
        p.reject(new Error(m.message));
        break;
      }
      case "trapped":
        trap(m.id, m.message);
        break;
      case "need": {
        const rank = m.id === null ? RANKS.data : pending.get(m.id)?.job.rank;
        // Cancelled while the worker was asking.
        if (rank !== undefined) fetches?.need(m.id ?? OPENING, m.ranges, rank);
        break;
      }
      case "whole":
        void readAll();
        break;
    }
  };

  /** Reads the rest of a file in parts and opens it again. */
  const readAll = async () => {
    const ranges = parts;
    if (!ranges) return;
    if (locked && settled) return end(new Error(lost));
    parts = null;
    fetches?.reset();
    fetches = null;
    stop();
    try {
      const data = await readWhole(ranges, reading.signal);
      if (ended) return;
      bytes = new Blob([data as Uint8Array<ArrayBuffer>]);
      onWhole();
      void launch(data.buffer as ArrayBuffer);
    } catch (error) {
      end(error as Error);
    }
  };

  const feed = (offset: number, data: Uint8Array) => {
    const copy = data.slice().buffer;
    post({ type: "feed", offset, data: copy }, [copy]);
  };

  async function launch(first?: ArrayBuffer): Promise<void> {
    // Tiles of the worker that ended are drawn again.
    for (const p of pending.values()) p.tiles.length = 0;
    // What it was waiting for is asked again; what was read is kept.
    fetches?.reset();
    try {
      const data = parts ? null : (first ?? (await bytes!.arrayBuffer()));
      if (ended || worker) return;
      const w = start();
      worker = w;
      w.onmessage = (e: MessageEvent<FromWorker>) => {
        if (worker !== w) return;
        receive(e.data);
        watch();
      };
      w.onerror = (e) => {
        if (worker !== w) return;
        const message = e.message || "the PDF engine stopped";
        if (!loaded) end(new PdfEngineError(message));
        else trap(null, message);
      };
      if (fonts) {
        sendIndex();
        for (const [name, bytes] of given) sendFont(name, bytes);
      }
      if (data) post({ type: "open", data, ...told, ...(office && { office: office.open }) }, [data]);
      else {
        post({ type: "open-ranged", size: parts!.size, ...told });
        for (const piece of fetches!.pieces()) feed(piece.offset, piece.data);
        post({ type: "ready", id: null });
      }
      held = false;
      watch();
    } catch (error) {
      end(settled ? (error as Error) : new PdfEngineError(String(error)));
    }
  }

  if (source instanceof Uint8Array) {
    bytes = new Blob([source as Uint8Array<ArrayBuffer>]);
    const whole = source.byteOffset === 0 && source.byteLength === source.buffer.byteLength && source.buffer instanceof ArrayBuffer;
    void launch((whole ? source.buffer : source.slice().buffer) as ArrayBuffer);
  } else {
    parts = source;
    fetches = createFetches(source, {
      got: (piece) => feed(piece.offset, piece.data),
      ready: (id) => post({ type: "ready", id: id === OPENING ? null : id }),
      failed: (error) => end(error),
    });
    void launch();
  }

  return {
    opened,
    request(job) {
      const id = next++;
      const done = new Promise<Result>((resolve, reject) => {
        if (ended) return reject(ended);
        if (dead.has(job.page)) return resolve({ dead: true });
        const p: Pending = { job: { ...job, id } as Job, had: 0, tiles: [], resolve, reject };
        pending.set(id, p);
        if (ready) ask(p);
        // Armed by the first of them only: asking more does not give more time.
        if (pending.size === 1) watch();
      });
      return { id, done };
    },
    cancel(id) {
      const p = pending.get(id);
      if (!p) return;
      pending.delete(id);
      fetches?.drop(id);
      if (ready) post({ type: "cancel", id });
      p.reject(aborted());
      if (!pending.size) watch();
    },
    setRank(id, rank) {
      const p = pending.get(id);
      if (!p || p.job.rank === rank) return;
      p.job = { ...p.job, rank };
      fetches?.setRank(id, rank);
      if (ready) post({ type: "rank", id, rank });
    },
    forget(page) {
      if (ready) post({ type: "forget", page });
    },
    setLayers(off) {
      layersOff = off;
      if (ready) post({ type: "set-layers", off });
    },
    fontsVersion: () => version,
    fontsSettled: () => fetching.then(() => version),
    destroy: () => end(aborted()),
  };
}
