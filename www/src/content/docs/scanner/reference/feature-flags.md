---
title: Feature flags
description: Cargo build features for exav, covering YARA, HTTP, decryption, DLP, and per-format extractors, so a build compiles only what it uses.
---

exav feature-gates optional capability, so a build compiles only what it uses,
for auditability, `unsafe` surface and binary or WASM size. These are Cargo
`--features` on `exav`; the format and `decrypt` features forward through
`exav-core` to `exav-unpack`. The library crates' own features are on their
pages: [exav-core](/subprojects/exav-core/#features),
[exav-unpack](/unpack/rust/#features),
[`@exav/unpack-wasm`](/unpack/wasm/#builds),
[exav-render](/subprojects/exav-render/) and
[exav-imagehash](/subprojects/exav-imagehash/#as-a-library).

## Default features

```toml
default = ["yara", "all-formats", "decrypt", "dlp", "phishing", "icap", "http-listen", "image-hash", "text", "qr"]
```

This is what `cargo install exav` builds. It is pure Rust and links no TLS stack;
fetching over HTTP is opt-in.

The [release binaries](/scanner/getting-started/installation/#prebuilt-binaries) and the
[Docker image](/scanner/guides/docker/) are built with `full`, which is every
feature for users: the default ones, `http`, `text-pdf`, `text-office`, `office-draw` and
`thumbnail`. The program is larger, and it scans the text of more documents. The
options that are off by default are off there too.

## Capability features

| Feature | In default? | What it adds |
|---|---|---|
| `yara` | yes | YARA rule matching through the native engine. Disabling it drops the YARA parser and evaluator; rule files then still load but never match, with a warning at load. |
| `all-formats` | yes | Every archive and container extractor (see below). |
| `decrypt` | yes | Decryption of encrypted ZIP, 7z, RAR, PDF, DMG and Office content (see [Encryption and passwords](/scanner/reference/formats/#encryption-and-passwords)). Without it that content is reported `PASSWORD-PROTECTED`. |
| `dlp` | yes | The structured-data leak heuristics (`--dlp-credit-cards` / `--dlp-ssns`). A build without the feature refuses the flags. |
| `phishing` | yes | The phishing heuristic `--detect phishing` runs, and the `.pdb`/`.gdb`/`.wdb` URL lists it reads. A build without the feature refuses `--detect phishing`, and `--detect all` unless `--no-detect phishing` is given too. |
| `image-hash` | yes | `fuzzy_img#` subsignatures, through [exav-imagehash](/subprojects/exav-imagehash/) and its image decoders. Without it those signatures load as unsupported (counted, with the reason), and no image is ever decoded. |
| `text` | yes | [The text a reader sees](/scanner/reference/formats/#the-text-a-reader-sees) of Markdown, HTML, the XML parts of Office and OpenDocument files and the hyperlinks of their packages, an email's headers, a PDF's link targets, IFC models, and DXF/DWG drawings, matched as one more text view. Read by [exav-render](/subprojects/exav-render/#text)'s `text` (pulldown-cmark, html5gum's tokenizer, quick-xml, mail-parser). Not under `--clamav-compat`. |
| `text-pdf` | **no** | And PDF's, read by exav-render's copies of hayro-font and hayro-interpret over the scanner's PDF parser (safe Rust, with the decoded size of every stream bounded by `--max-object-bytes`). With `qr`, `--qr` also draws the pages of a PDF and the layouts of a DWG or DXF and searches them for codes. Off by default because it adds the crates for fonts, curves, colours and the image decoders. |
| `text-office` | **no** | And the legacy and flat office formats (DOC, XLS, PPT, RTF, SYLK, Numbers, Pages, Keynote and others, listed under [the text a reader sees](/scanner/reference/formats/#the-text-a-reader-sees)), read by [exav-render](/subprojects/exav-render/#text)'s `text-office`. Safe Rust and within the scan's limits, but the largest readers of the scan, so not a default. The speaker notes of PPT and FODP files and the text of animations are not in the view (those of PPTX and ODP files are, in the default build). |
| `qr` | yes | [QR codes](/scanner/reference/formats/#qr-codes) in images, read by `exav-qr` (rqrr vendored without `unsafe`) when `--qr` asks: each payload is matched as a text view and its link judged by `--detect phishing`. `--qr` is off unless given. Not under `--clamav-compat`. A build without the feature refuses the flag. |
| `docx`, `xlsx`, `pptx` | **no** | The pages of documents (`docx`), the sheets of workbooks (`xlsx`) and the slides of presentations (`pptx`), drawn by [exav-render](/subprojects/exav-render/) with its fonts built in, the older and open formats of each kind too. With `qr`, `--qr` also reads the codes they draw; alone they change nothing in a scan. |
| `office-draw` | **no** | `docx`, `xlsx` and `pptx`. |
| `icap` | yes | The [ICAP (RFC 3507) server](/scanner/guides/icap/) and the options of its address (`?idle-secs=` and the others). Pure Rust, no extra dependencies; binds nothing unless an `icap://` address is given. |
| `thumbnail` | **no** | [Thumbnails](/scanner/guides/daemon/#thumbnails) from the daemon, drawn by [exav-render](/subprojects/exav-render/#thumbnails) with its fonts built in; Office files of the three kinds included, so it holds `office-draw`: with `qr`, `--qr` then reads the codes their pages draw too. Off at run time unless `--thumbnail` is given; a build without the feature refuses the flag. |
| `http-listen` | yes | The [HTTP server](/scanner/guides/http/) (`--listen http://…`), with no TLS stack; binds nothing unless an `http://` address is given. |
| `http` | **no** | HTTP(S) support: both halves below, and the only thing that links a TLS stack (`ureq` → `rustls` → `ring`). In `exav-core`, `http` is only the range-request backend (`dep:ureq` and `dep:rustls`); in `exav` it is `http = ["http-scan", "http-update"]`. |
| `http-scan` | no | Scanning an `http(s)://` argument, and the daemon's `SCANURL` command. Both also need `--allow-http-scan` at run time. |
| `http-update` | no | Signature auto-update over HTTP (`--auto-update` with `--sig-sources` or `--db-url`), through the [`exav-update`](/subprojects/exav-update/) crate. |

The split lets an updater-only daemon take `http-update` without compiling in
the network-facing `SCANURL` command (a client making the daemon fetch an
arbitrary URL).

## Adding HTTP support

```sh
# From source: URL scanning (http-scan) plus signature auto-update (http-update)
cargo build --release -p exav --features http

# From crates.io
cargo install exav --features http --locked
```

Or only the half you need:

```sh
# Scan http(s):// arguments, without the updater
cargo build --release -p exav --features http-scan

# Fetch signature updates, without SCANURL
cargo build --release -p exav --features http-update
```

The published container image and the release binaries have both.

## The test-only features

A feature whose name starts with `_` is for exav's own tests, fuzzing and
debugging, or shared by other features: it is not meant to be asked for, and it
can change in any release.

`_testing-faults` lets a scanned file ask a decoder to fail, so the tests can check
what exav reports when one does. It is declared in four crates and is in the
default set of none:

| Crate | Declaration |
|---|---|
| `exav-unpack` | the leaf: the marker is matched and the fault raised here |
| `exav-core` | forwards to `exav-unpack/_testing-faults` |
| `exav` | forwards to `exav-core/_testing-faults` |
| `exav-unpack-wasm` | an independent leaf, keyed on the member name |

With it on, a reserved byte marker in a container's first bytes raises a fault
when `walk` dispatches it (`__exav_panic__` a panic, `__exav_abort__` an abort,
`__exav_stack__` unbounded recursion). The WASM package keys the same idea on a
member name and offers `__exav_panic__`, `__exav_oom__` and `__exav_stack__`.

A panic must come back as a reported result rather than a dead process. An abort
or a stack overflow cannot be contained inside the process; the tests check that
both are reported, not taken for clean. `make test-native` runs the checks with
the feature on, and the browser package runs them in `npm run test:e2e`.

It is never in a shipped build: the container image, release binaries and npm
package are built without it, and no default enables it.

## Smaller builds

Turn off the defaults and pick what you need:

```sh
# Archive formats and decryption only: no YARA, DLP, phishing, ICAP,
# image hashing, visible-text views or QR codes
cargo build --release -p exav --no-default-features --features all-formats,decrypt

# A ZIP scanner with YARA
cargo build --release -p exav --no-default-features --features yara,zip
```

`exav` always has the gzip and tar extractors: a `.cvd` is a gzipped tar, so
loading signatures needs them. A ZIP member compressed with bzip2, LZMA, zstd
or XZ also needs that codec's feature (`bzip2`, `lzip`, `zstd`, `xz`); without
it the member is reported `UNSCANNABLE`. PPMd needs only `zip`.

## Per-format features

`all-formats` is the umbrella; each extractor can also be selected on its own.
The names are `exav-unpack`'s, listed with what they cover under
[its features](/unpack/rust/#features). Every one is forwarded through
`exav-core` to `exav`, so each can be named on a `cargo build -p exav` line. A
format exav recognises but was built without is reported `UNSCANNABLE`, never
called clean.
