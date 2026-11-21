// pdf.js imports this module when `${wasmUrl}openjpeg.wasm` (or `jbig2.wasm`)
// does not instantiate, and calls its default export. Behind it is
// exav-render's decoder, in the WebAssembly module embedded above, so that
// nothing else is fetched. pdf.js calls the export in one of two ways:
//
// - Up to 6.4, with no argument. What it returns stands for the Emscripten
//   module, of which pdf.js uses `_malloc`, `_free`, `writeArrayToMemory`,
//   `_jp2_decode` (or `_jbig2_decode` and `_ccitt_decode`), then `imageData`
//   and `errorMessages`. The pointers are handles to buffers kept here.
// - From 6.5, with the imports of its Emscripten glue. What it returns stands
//   for the wasm instance's exports, which the glue reads by their minified
//   names, and the decoders hand their output back through the glue's
//   imports, with pointers into the memory exported here. The names change
//   with each pdf.js build: `PDFJS_ABI` holds the ones of the host's pdf.js,
//   written in by `@exav/viewer/vite` and `exav-viewer-assets` when they copy
//   this file.
//
// In both, the decoder sees only a copy of the bytes, never an address pdf.js
// computed.

const PDFJS_ABI = null;

// 6.5 takes the exports synchronously, so the module is compiled before it is
// asked for any.
const compiled = await WebAssembly.compile(wasmBytes());

function wasmBytes() {
  const text = atob(WASM);
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

function decoder() {
  let api = null;
  // A trap (a decoder panic, or memory exhausted) leaves an instance
  // unusable: the next call gets a new one.
  const live = () => {
    if (!api) {
      const b = bindings();
      b.initSync({ module: compiled });
      api = b;
    }
    return api;
  };
  const call = (f) => {
    try {
      return f(live());
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) api = null;
      throw e;
    }
  };
  return { call, exports: live() };
}

export default function createDecoder(imports) {
  return imports === undefined ? emscriptenModule() : wasmExports(imports);
}

function emscriptenModule() {
  const { call, exports } = decoder();

  const buffers = new Map();
  let next = 8;
  const input = (ptr, size) => buffers.get(ptr)?.subarray(0, size) ?? new Uint8Array(0);
  const m = {
    imageData: null,
    _malloc(size) {
      const ptr = next;
      next += 8;
      buffers.set(ptr, new Uint8Array(size));
      return ptr;
    },
    _free(ptr) {
      buffers.delete(ptr);
    },
    writeArrayToMemory(array, ptr) {
      buffers.get(ptr)?.set(array);
    },
  };

  if (exports.decodeJpx) {
    // Returns non-zero with `errorMessages` set on failure, as OpenJPEG's does.
    m._jp2_decode = (ptr, size, numComponents, isIndexedColormap, smaskInData, reducePower) => {
      try {
        const out = call((a) => a.decodeJpx(input(ptr, size), numComponents, !!isIndexedColormap, !!smaskInData, reducePower | 0, false));
        m.imageData = out ? new Uint8ClampedArray(out.buffer, out.byteOffset, out.length) : null;
        return 0;
      } catch (e) {
        m.errorMessages = e instanceof Error ? e.message : String(e);
        return 1;
      }
    };
  }
  if (exports.decodeJbig2) {
    // No `imageData` is the failure, as with PDFium's.
    m._jbig2_decode = (ptr, size, width, height, globalsPtr, globalsSize) => {
      try {
        const globals = globalsSize > 0 ? input(globalsPtr, globalsSize) : new Uint8Array(0);
        const out = call((a) => a.decodeJbig2(input(ptr, size), width, height, globals));
        m.imageData = new Uint8ClampedArray(out.buffer, out.byteOffset, out.length);
      } catch {
        m.imageData = null;
      }
    };
    m._ccitt_decode = (ptr, size, width, height, k, endOfLine, encodedByteAlign, blackIs1, columns, rows) => {
      try {
        m.imageData = call((a) => a.decodeCcitt(input(ptr, size), width, height, k, !!endOfLine, !!encodedByteAlign, !!blackIs1, columns, rows));
      } catch {
        m.imageData = null;
      }
    };
  }
  return m;
}

function wasmExports(imports) {
  const abi = PDFJS_ABI;
  if (!abi) throw new Error("no PDFJS_ABI: this file is served by @exav/viewer/vite or exav-viewer-assets, which fill it in");
  const { call, exports } = decoder();
  const env = imports.a;
  const growHeap = env[abi.imports._emscripten_resize_heap];

  // A bump allocator, reset once everything is freed: pdf.js holds at most
  // the input and the JBIG2 globals across a call.
  const memory = new WebAssembly.Memory({ initial: 16 });
  const BASE = 16;
  let top = BASE;
  const held = new Set();
  const malloc = (size) => {
    const ptr = top;
    top = Math.ceil((ptr + Math.max(size, 1)) / 8) * 8;
    // Grown through the glue, which then renews its views of the memory.
    if (top > memory.buffer.byteLength && !growHeap(top)) {
      top = ptr;
      throw new RangeError(`cannot allocate ${size} bytes`);
    }
    held.add(ptr);
    return ptr;
  };
  const free = (ptr) => {
    held.delete(ptr);
    if (held.size === 0) top = BASE;
  };
  const view = (ptr, size) => new Uint8Array(memory.buffer, ptr, size);
  /** `bytes` in the memory for as long as `use` runs. */
  const lend = (bytes, use) => {
    const ptr = malloc(bytes.length);
    try {
      view(ptr, bytes.length).set(bytes);
      use(ptr);
    } finally {
      free(ptr);
    }
  };

  const out = {
    [abi.exports.memory]: memory,
    [abi.exports.ctors]() {},
    [abi.exports._malloc]: malloc,
    [abi.exports._free]: free,
  };

  if (exports.decodeJpx) {
    const setImageData = env[abi.imports._setImageData];
    const storeErrorMessage = env[abi.imports._storeErrorMessage];
    // Returns non-zero after `storeErrorMessage` on failure, as OpenJPEG's does.
    out[abi.exports._jp2_decode] = (ptr, size, numComponents, isIndexedColormap, smaskInData, reducePower, padComponents) => {
      try {
        const image = call((a) => a.decodeJpx(view(ptr, size), numComponents, !!isIndexedColormap, !!smaskInData, reducePower | 0, !!padComponents));
        // Without an error, pdf.js would go on with no pixels and fail on them.
        if (!image) throw new Error("Unsupported JPEG 2000 image");
        lend(image, (p) => setImageData(p, image.length));
        return 0;
      } catch (e) {
        lend(new TextEncoder().encode(`${e instanceof Error ? e.message : String(e)}\0`), storeErrorMessage);
        return 1;
      }
    };
  }
  if (exports.decodeJbig2) {
    // Rows handed back unpadded (pitch8 = pitch32), once for the whole image.
    // No `setImageData` is the failure, as with PDFium's.
    const setImageData = env[abi.imports._setImageData];
    const deliver = (image) => lend(image, (p) => setImageData(p, image.length, image.length, 1));
    out[abi.exports._jbig2_decode] = (ptr, size, width, height, globalsPtr, globalsSize) => {
      let image;
      try {
        const globals = globalsSize > 0 ? view(globalsPtr, globalsSize) : new Uint8Array(0);
        image = call((a) => a.decodeJbig2(view(ptr, size), width, height, globals));
      } catch {
        return;
      }
      deliver(image);
    };
    out[abi.exports._ccitt_decode] = (ptr, size, width, height, k, endOfLine, encodedByteAlign, blackIs1, columns, rows) => {
      let image;
      try {
        image = call((a) => a.decodeCcitt(view(ptr, size), width, height, k, !!endOfLine, !!encodedByteAlign, !!blackIs1, columns, rows));
      } catch {
        return;
      }
      deliver(image);
    };
  }
  return out;
}
