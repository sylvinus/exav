// The public entry point.
//
// The wasm module beneath this is synchronous throughout, because exav's
// archive readers read by offset, synchronously, and meeting them on their own
// terms is what lets a browser build share them instead of carrying a second
// set. Synchronous reads of a `File` need `FileReaderSync`, which exists only
// inside a Worker, so this file routes a `File` to a Worker and presents the
// async API a page actually wants.
//
// Bytes already in memory take no Worker, so that path runs in-process, until
// the module in the page traps: from then on they go to a Worker too.

import init, {
  Archive as WasmArchive,
  unpack as wasmUnpack,
} from "../pkg/exav_unpack_wasm.js";
// By namespace: a build without the `zip` feature has no `zipTail`, and a
// named import of it would fail the whole module at load.
import * as pkg from "../pkg/exav_unpack_wasm.js";

export function detectFormat(data) {
  return helper("detectFormat", () => pkg.detectFormat(data));
}

export function joinVolumes(files) {
  return helper("joinVolumes", () => pkg.joinVolumes(files));
}

export function isVolumePart(name) {
  return helper("isVolumePart", () => pkg.isVolumePart(name));
}

export function volumeSet(name, names) {
  return helper("volumeSet", () => pkg.volumeSet(name, names));
}

export function joinSet(scheme, parts) {
  return helper("joinSet", () => pkg.joinSet(scheme, parts));
}

export function zipTail(tail, size) {
  if (!("zipTail" in pkg)) throw new Error("zipTail needs a build with the zip feature");
  return helper("zipTail", () => pkg.zipTail(tail, size));
}

/**
 * Instantiate the module, once: every method below awaits it. A load that
 * failed (the network) is tried again by the next call.
 */
let initialized = null;
function ready(...args) {
  if (!initialized) {
    const loading = init(...args);
    initialized = loading;
    loading.catch(() => (initialized = null));
  }
  return initialized;
}
export default ready;

/**
 * Set by the first trap of the module in this page, which is then not called
 * again. Its memory stays taken until the page is closed: the generated glue
 * holds the one instance it made and has no way to drop it.
 */
let crashed = false;

/**
 * Run something against the in-process module, and say so when it traps.
 *
 * `wasm32-unknown-unknown` is a `panic = "abort"` target: the `catch_unwind`
 * that turns a decoder panic into a returned limit everywhere else in exav
 * catches nothing here.
 */
function inProcess(fn) {
  try {
    return fn();
  } catch (e) {
    // An ordinary `Err` from the Rust side arrives here as a thrown value too
    // ("index out of bounds", "no password"): a caller's own mistake is not a
    // decoder crash.
    //
    // A trap does not arrive under one name. A panic or a failed allocation
    // aborts and surfaces as `WebAssembly.RuntimeError`, an exhausted stack as
    // a plain `RangeError`.
    const trapped = e instanceof WebAssembly.RuntimeError || e instanceof RangeError;
    if (!trapped) throw e;
    crashed = true;
    throw new Error(`the decoder trapped on this archive: ${(e && e.message) || e}`);
  }
}

/** A synchronous function: it runs in the page or not at all. */
function helper(name, fn) {
  if (crashed) {
    throw new Error(
      `the decoder trapped earlier in this page, and ${name} only runs in the page: reload it`,
    );
  }
  return inProcess(fn);
}

// ---------------------------------------------------------------------------
// Worker plumbing
// ---------------------------------------------------------------------------

let sharedWorker = null;
let nextRequestId = 1;
const pending = new Map();
/** Workers terminated here: a message posted to one is never answered. */
const stopped = new WeakSet();

/** The shared Worker, made from `override` or this package's script if there is none. */
function archiveWorker(override) {
  if (sharedWorker) return sharedWorker;
  const earlier = crashed ? "the decoder trapped earlier in this page, so this needs a Worker; " : "";
  if (override && stopped.has(override)) {
    throw new Error(`${earlier}options.worker was stopped after a failure: pass a new Worker`);
  }
  try {
    sharedWorker = spawnWorker(override, earlier);
  } catch (e) {
    throw new Error(`${earlier}no archive worker can be made here: ${(e && e.message) || e}`);
  }
  return sharedWorker;
}

function spawnWorker(override, earlier) {
  const worker =
    override ?? new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  // A Worker that errs before its first answer never ran: its script did not
  // load, or the page's policy forbids it.
  let answered = false;
  worker.onmessage = (event) => {
    answered = true;
    const { id, ok, value, error, trapped } = event.data;
    if (trapped) return retire(error);
    const waiting = pending.get(id);
    if (!waiting) return;
    pending.delete(id);
    if (ok) waiting.resolve(value);
    else waiting.reject(new Error(error));
  };
  // A Worker that dies takes every outstanding request with it. Leaving those
  // Promises unsettled would hang the caller forever with no way to find out
  // why, so they are all rejected with the reason.
  //
  // This is the containment `catch_unwind` cannot give here. A decoder panic
  // traps the module, and on a `panic = "abort"` target there is no catching
  // it in Rust, but a Worker is disposable in a way a page is not. The trap
  // takes an instance the caller does not own, every request that instance held
  // is answered with an error rather than left unanswered, and the next archive
  // opens on a fresh one.
  const retire = (message, started = true) => {
    const why = new Error(
      started
        ? `the decoder trapped in the archive worker: ${message || "unknown error"}`
        : `${earlier}the archive worker failed to start: ${message || "no reason given (its script did not load, or the page's Content-Security-Policy forbids it)"}`,
    );
    for (const [, waiting] of pending) waiting.reject(why);
    pending.clear();
    if (sharedWorker === worker) sharedWorker = null;
    stopped.add(worker);
    worker.terminate();
  };
  worker.onerror = (event) => retire(event.message, answered);
  return worker;
}

function call(worker, op, args, transfer = []) {
  const id = nextRequestId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, op, args }, transfer);
  });
}

/**
 * Bytes to transfer to a Worker: a copy, so that the caller's buffer is neither
 * detached nor, for a view of a larger one, cloned whole.
 */
function copyForWorker(source) {
  if (source instanceof ArrayBuffer) return new Uint8Array(source.slice(0));
  if (source instanceof Uint8Array) return new Uint8Array(source);
  throw new Error(
    "the decoder trapped earlier in this page, so archives are now read in a Worker, " +
      "which takes a Blob, a Uint8Array or an ArrayBuffer: reload the page to use a reader",
  );
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/**
 * Present one member the way callers consume it.
 *
 * `data` is a ReadableStream, and `bytes` the same content as a Uint8Array.
 * The stream is what crosses into a page that wants to pipe the member
 * somewhere; the bytes are what everything else wants, and deriving one from
 * the other at the call site is a step every caller was repeating.
 */
function presentEntry(raw) {
  const bytes = raw.data;
  return {
    name: raw.name,
    bytes,
    get data() {
      return new Blob([bytes]).stream();
    },
    encrypted: raw.encrypted,
    unsupported: raw.unsupported,
  };
}

// ---------------------------------------------------------------------------
// Archive
// ---------------------------------------------------------------------------

/**
 * An open archive.
 *
 * Obtained from `Archive.open`. Members are listed without extracting them, and
 * extracted one at a time: for a `File` that means the archive is never held
 * in memory whole.
 */
export class Archive {
  #worker = null;
  #handle = 0;
  #local = null;
  #format = "";
  #closed = false;
  /** Opened in the page's module, which has trapped since. */
  #lost = false;

  constructor(guard) {
    if (guard !== Archive) {
      throw new TypeError("use Archive.open()");
    }
  }

  /**
   * Open an archive.
   *
   * `source` is a `File`/`Blob`, which is read a piece at a time in a Worker,
   * or a `Uint8Array`/`ArrayBuffer`, which is read in-process (in a Worker,
   * from a copy, once the page's module has trapped).
   *
   * `options.worker` supplies a Worker instead of letting this module create
   * one, for bundlers that cannot resolve `new URL("./worker.js",
   * import.meta.url)`.
   */
  static async open(source, limits, options = {}) {
    const archive = new Archive(Archive);

    if (source instanceof Blob) return archive.#openInWorker(source, limits, options);

    // Everything else runs in-process: bytes are already in memory, and a
    // caller-supplied `read` is synchronous, so neither needs a Worker. What
    // counts as a valid source is decided in one place, in the wasm module:
    // duplicating that test here is how the two come to disagree.
    if (!crashed) await ready();
    // Looked at after the wait: another archive may have trapped during it.
    if (crashed) {
      const copy = copyForWorker(source);
      return archive.#openInWorker(copy, limits, options, [copy.buffer]);
    }
    inProcess(() => {
      archive.#local = WasmArchive.open(
        source instanceof ArrayBuffer ? new Uint8Array(source) : source,
        limits,
      );
      archive.#format = archive.#local.format();
    });
    return archive;
  }

  // Each call here replaces a Worker that trapped: the caller that opens the
  // next archive does not inherit the last one's failure.
  async #openInWorker(source, limits, options, transfer) {
    this.#worker = archiveWorker(options.worker);
    const { handle, format } = await call(this.#worker, "open", { source, limits }, transfer);
    this.#handle = handle;
    this.#format = format;
    return this;
  }

  /** Run `fn` on the archive in the page, and let go of it if the module traps. */
  #inPage(fn) {
    try {
      return inProcess(() => fn(this.#local));
    } catch (e) {
      if (crashed) this.#drop();
      throw e;
    }
  }

  // Unregisters the wrapper's finalizer too, which would call into the trapped
  // module. `__destroy_into_raw` is wasm-bindgen's.
  #drop() {
    this.#local?.__destroy_into_raw?.();
    this.#local = null;
    this.#lost = true;
  }

  /** The detected format's name. Known since `open`, so no round trip. */
  format() {
    return this.#format;
  }

  #check() {
    if (this.#closed) throw new Error("archive is closed");
    // A trapped Worker is replaced, not reused, so an archive opened on the old
    // one no longer refers to anything. `postMessage` to a dead Worker neither
    // throws nor arrives, which would leave the caller waiting on a promise
    // that can never settle, worse than an error, because nothing ever says
    // the scan did not happen.
    if (this.#worker && this.#worker !== sharedWorker) {
      throw new Error(
        "the archive worker was replaced after a decoder trap; reopen this archive",
      );
    }
    if (this.#local && crashed) this.#drop();
    if (this.#lost) {
      throw new Error(
        "the decoder trapped in the page, where this archive was open; reopen this archive",
      );
    }
  }

  /**
   * Every member's metadata, decoding nothing it can avoid.
   *
   * Where the archive carries an index (a ZIP's central directory, a tar's
   * headers) this decompresses nothing, and `uncompressedSize` is what the
   * archive declares, or -1 where it declares none (a gzip or xz stream). A
   * format read whole (ARJ) is decoded to be listed.
   */
  async list(passwords) {
    this.#check();
    return this.#local
      ? this.#inPage((local) => local.list(passwords))
      : call(this.#worker, "list", { handle: this.#handle, passwords });
  }

  /** Extract one member by index. */
  async extract(index, passwords) {
    this.#check();
    const raw = this.#local
      ? this.#inPage((local) => local.extract(index, passwords))
      : await call(this.#worker, "extract", { handle: this.#handle, index, passwords });
    return presentEntry(raw);
  }

  /**
   * Extract every member.
   *
   * Bounded by one budget across the whole archive, so `maxMembers` and
   * `maxExtractedBytes` apply to the archive rather than to each member. Where
   * a limit stops the walk, the last entry says so instead of the list simply
   * ending.
   */
  async extractAll(passwords) {
    this.#check();
    const raw = this.#local
      ? this.#inPage((local) => local.extractAll(passwords))
      : await call(this.#worker, "extractAll", { handle: this.#handle, passwords });
    return raw.map(presentEntry);
  }

  /**
   * Release the archive.
   *
   * For a `File` this frees the buffered reader inside the Worker, which would
   * otherwise live as long as the Worker does. Calling it twice is harmless.
   */
  async close() {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#local && crashed) {
      this.#drop();
    } else if (this.#local) {
      const local = this.#local;
      this.#local = null;
      try {
        local.free();
      } catch {
        // Refused while a call on it runs: `close` from the caller's `read`.
      }
    } else if (this.#worker && this.#worker === sharedWorker) {
      // A replaced Worker took the archive with it, and answers nothing; one
      // that traps before it answers does too: closed all the same.
      await call(this.#worker, "close", { handle: this.#handle }).catch(() => {});
    }
  }
}

/**
 * Extract every member from bytes already in memory.
 *
 * The one-line form of `Archive.open` + `extractAll` for callers that have the
 * bytes and want the contents. Takes no Worker until the page's module has
 * trapped.
 */
export async function unpack(data, passwords, limits) {
  if (!crashed) await ready();
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (crashed) {
    const copy = copyForWorker(bytes);
    const args = { data: copy, passwords, limits };
    return (await call(archiveWorker(), "unpack", args, [copy.buffer])).map(presentEntry);
  }
  return inProcess(() => wasmUnpack(bytes, passwords, limits)).map(presentEntry);
}
