---
title: Technical architecture
description: How exav's crates and WebAssembly packages depend on each other, and why the extractor, the emulator and the decoders are crates of their own.
---

exav is a Cargo workspace of focused crates rather than one binary, plus two
WebAssembly packages built outside the workspace with their own profile. How
the scanner works inside is in
[How scanning works](/scanner/concepts/how-it-works/), and how the extractor
does in [How extraction works](/unpack/how-it-works/).

## How the crates compose

The CLI (which is also the daemon) drives the scanning engine, `exav-core`,
which also builds its own WASI binary, `exav-wasm` (feature `wasi-bin`). Two
front ends use the extractor, `exav-unpack`, directly: the archive grep and
`@exav/unpack-wasm`. `@exav/viewer`'s wasm modules are built from
`exav-render`; its text, PDF and detection modules also use `exav-unpack`.

`exav-core` hashes images through `exav-imagehash` (the `image-hash`
feature), which decodes them with `exav-render`. `exav-render` reads QR codes
with `exav-qr` (its `qr` feature). exav-render reads DWG and DXF
with exav-unpack's drawing parsers (its `dwg` feature), and its text layer
reads HTML and the XML parts of documents with exav-unpack's (its `text`
feature). That layer, the text a reader sees in a document, is also what the
scanner (`exav-core`'s `text` feature) and the archive grep (its
`text` feature) read documents through. The scanner draws for two things:
`--qr`, to read the codes in the pages of PDFs and the layouts of drawings (in a
build with `text-pdf`) and in Office files (with `office-draw`), and the
daemon's thumbnails (with `thumbnail`).
`exav-update`, behind the `http-update` feature (part of `http`), sits to the
side, feeding fresh signatures out of band.

`exav-render` is the entry point to everything that is drawn, and the crate to
use. Its larger parts are crates of their own, below it and not in the graph,
none of which uses another format's:

- `exav-render-pdf`: the pages of a PDF, its text, links and outline;
- `exav-render-cad`: DWG and DXF drawings, IFC and STEP, and the mesh formats;
- `exav-render-docx`, `exav-render-xlsx` and `exav-render-pptx`: Word, Excel and
  PowerPoint files;
- `exav-render-shared` (the rasterizer and the picture formats, for the first
  two) and `exav-render-ooxml` (what the Office ones share) are internal: their
  interface changes without notice.

The office converters are modules of `exav-render`:
spreadsheets (`sheets`) to XLSX, presentations and drawings (`slides`) to
PPTX and text documents (`docs`) to DOCX, each behind a feature
(`office-sheets`, `office-slides`, `office-docs`, or `office` for the three),
and a `common` module they share (ZIP packages, ODF's XML, code pages,
compound files, iWork archives) that is not public. None is in the default
feature set. Under the office features the crate adds `quick-xml`,
`encoding_rs`, `md-5` and `sha1` to its dependencies; ZIP packages are read
and written by exav-unpack. The scanner links all of them
already, through exav-unpack, so `text-office` adds code but no crate.
The viewer builds `sheets`, `slides` and `docs` into one wasm module each.

The Word, Excel and PowerPoint crates are a changed, render-only copy of
BetterOffice, with stand-ins for the outside crates it called, and they open
packages through exav-unpack's ZIP reader. The server and the browser run the
same code.

Every arrow points down: nothing calls anything above it, which is what lets
the extraction, decoding and hashing crates be taken on their own. Dashed
arrows are optional dependencies, each behind the Cargo feature it is
labelled with.

<div class="diagram">
<svg viewBox="0 0 790 820" role="img" aria-labelledby="craten crated" style="width:100%;height:auto;max-width:790px">
  <title id="craten">exav crate dependency graph</title>
  <desc id="crated">Four front ends sit on top: exav, exav-viewer (the wasm
  half of @exav/viewer), exav-grep and exav-unpack-wasm. exav depends on
  exav-core, and on exav-update behind the http-update feature. exav-core also
  builds exav-wasm, its wasm32-wasip1 binary. exav-core depends on
  exav-imagehash behind the image-hash feature, on exav-render behind the
  text feature, on exav-unpack, on exav-pe-emu for the PE reader, and
  on exav-x86 for the bytecode disassembly API. exav-imagehash and exav-viewer
  depend on exav-render, and exav-grep does behind its text feature.
  exav-imagehash also depends on exav-unpack, and exav-viewer does behind its
  text, pdf and sniff features. exav-render, which holds the image decoders, the
  DWG, DXF, IFC, STEP, STL, OBJ, PLY and glTF readers, the PDF, DICOM and invoice
  readers, the office converters and the text layer,
  depends on exav-unpack behind its dwg and text features, and on exav-qr
  behind its qr feature. exav-grep and exav-unpack-wasm depend on exav-unpack,
  which depends on exav-pe-emu for the PE reader. exav-pe-emu depends on
  exav-x86 behind its emu feature.</desc>
  <defs>
    <marker id="crate-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M0 0 L8 4 L0 8 z" fill="currentColor"/>
    </marker>
  </defs>
  <text x="4" y="14" fill="currentColor" font-family="system-ui, sans-serif" font-size="11" font-weight="600" letter-spacing=".08em" opacity="0.6">FRONT ENDS</text>
  <g fill="none" stroke="currentColor" stroke-width="1.5">
    <rect x="4" y="24" width="308" height="70" rx="6"/>
    <rect x="320" y="24" width="150" height="70" rx="6"/>
    <rect x="478" y="24" width="150" height="70" rx="6"/>
    <rect x="636" y="24" width="150" height="70" rx="6"/>
    <rect x="4" y="150" width="146" height="62" rx="6"/>
    <rect x="160" y="150" width="180" height="96" rx="6"/>
    <rect x="326" y="270" width="130" height="62" rx="6"/>
    <rect x="300" y="380" width="220" height="90" rx="6"/>
    <rect x="190" y="510" width="596" height="78" rx="6"/>
    <rect x="300" y="640" width="190" height="62" rx="6"/>
    <rect x="300" y="750" width="190" height="62" rx="6"/>
    <rect x="4" y="394" width="146" height="62" rx="6"/>
  </g>
  <g fill="currentColor" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="14" font-weight="600" text-anchor="middle">
    <text x="158" y="48">exav</text>
    <text x="395" y="48">exav-viewer</text>
    <text x="553" y="48">exav-grep</text>
    <text x="711" y="48">exav-unpack-wasm</text>
    <text x="77" y="174">exav-update</text>
    <text x="250" y="174">exav-core</text>
    <text x="391" y="294">exav-imagehash</text>
    <text x="410" y="404">exav-render</text>
    <text x="488" y="538">exav-unpack</text>
    <text x="395" y="664">exav-pe-emu</text>
    <text x="395" y="774">exav-x86</text>
    <text x="77" y="418">exav-qr</text>
  </g>
  <g fill="currentColor" font-family="system-ui, sans-serif" font-size="11.5" opacity="0.72" text-anchor="middle">
    <text x="158" y="66">malware scanner</text>
    <text x="158" y="82">CLI · daemon · ICAP server</text>
    <text x="395" y="66">file viewer, wasm</text>
    <text x="395" y="82">@exav/viewer</text>
    <text x="553" y="66">grep inside</text>
    <text x="553" y="82">archives</text>
    <text x="711" y="66">extractor, wasm</text>
    <text x="711" y="82">@exav/unpack-wasm</text>
    <text x="77" y="196">signature download</text>
    <text x="250" y="196">typing · patterns · hashes</text>
    <text x="250" y="214">YARA · .cbc VM</text>
    <text x="250" y="236">+ exav-wasm (WASI binary)</text>
    <text x="391" y="316">image hashes</text>
    <text x="410" y="426">image decoders · DWG · DXF</text>
    <text x="410" y="444">IFC · STEP · STL · OBJ · PLY · glTF</text>
    <text x="410" y="462">office converters · text layer</text>
    <text x="488" y="560">archives · disk images · documents</text>
    <text x="488" y="578">packed executables</text>
    <text x="395" y="684">packer stub emulator</text>
    <text x="395" y="794">x86 instruction decoder</text>
    <text x="77" y="440">QR code reader</text>
  </g>
  <g fill="currentColor" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11" opacity="0.72" text-anchor="start">
    <text x="46" y="134">http-update</text>
    <text x="346" y="194">image-hash</text>
    <text x="306" y="362">text</text>
    <text x="506" y="300">text</text>
    <text x="418" y="496">dwg · text</text>
    <text x="529" y="496" text-anchor="end">text</text>
    <text x="224" y="418">qr</text>
    <text x="403" y="730">emu</text>
    <text x="183" y="730">bytecode disasm</text>
  </g>
  <g fill="none" stroke="currentColor" stroke-width="1.5" marker-end="url(#crate-arrow)">
    <path d="M237 94 V146"/>
    <path d="M466 94 V376"/>
    <path d="M553 94 V506"/>
    <path d="M711 94 V506"/>
    <path d="M200 246 V506"/>
    <path d="M175 246 V781 H296"/>
    <path d="M175 671 H296"/>
    <path d="M391 332 V376"/>
    <path d="M326 320 H250 V506"/>
    <path d="M395 588 V636"/>
  </g>
  <g fill="none" stroke="currentColor" stroke-width="1.5" stroke-dasharray="4 4" marker-end="url(#crate-arrow)">
    <path d="M40 94 V146"/>
    <path d="M340 200 H391 V266"/>
    <path d="M300 246 V376"/>
    <path d="M500 94 V376"/>
    <path d="M410 470 V506"/>
    <path d="M458 94 V250 H535 V506"/>
    <path d="M300 425 H154"/>
    <path d="M395 702 V746"/>
  </g>
</svg>
</div>

Every crate in the graph is `#![forbid(unsafe_code)]` except `exav`, whose
daemon calls libc to fork its workers, set their limits, handle signals and
pass file descriptors between processes.
The `unsafe` that remains is in dependencies (see
[Dependencies](/project/dependencies/)).

Extraction touches hostile bytes first and hardest, so it lives in its own
crate with its own budget and panic containment. It also means one piece can be
used alone: a build system that needs to look inside archives does not need a
virus scanner, and a reverse engineer who wants to unpack a packed executable
needs neither.

`exav-pe-emu` sits below the extractor for the same reason. Running a packer's stub
is the one place where the scanner executes attacker-authored *control flow*
rather than parsing attacker-authored data, so it is its own crate with its own
budgets and no way to reach a syscall.

Each crate has its own page, with install instructions, API, and examples:
[exav-unpack](/unpack/rust/) and [`@exav/unpack-wasm`](/unpack/wasm/)
under Archive extraction, `@exav/viewer` under [File viewer](/viewer/), and the rest
under [Subprojects](/subprojects/).
