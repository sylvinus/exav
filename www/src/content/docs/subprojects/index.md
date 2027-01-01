---
title: Subprojects
description: The smaller pieces built alongside the exav scanner, each usable on its own, from grep inside archives, perceptual image hashes and the x86 emulator to the scanning engine as a library, the renderer, the decoder and the updater library.
---

exav is a workspace of focused pieces rather than one binary. Besides the three
products ([malware scanning](/scanner/getting-started/introduction/),
[archive extraction](/unpack/) and the [file viewer](/viewer/)), these
are useful without ever running a virus scan.

## Tools

| Crate | What it is |
|---|---|
| [exav-grep](/subprojects/exav-grep/) | grep for the inside of archives: search recursively through zip/rar/7z/tar/iso/OLE/PDF/email members, and with `--text` through the words of documents |
| [exav-imagehash](/subprojects/exav-imagehash/) | Perceptual image hashes with every step a parameter, reproducing ClamAV's `fuzzy_img` hash and Python imagehash's `phash` bit for bit, as a library and a CLI |
| [exav-pe-emu](/subprojects/exav-pe-emu/) | A sandboxed x86-32 emulator that unpacks packed Windows executables by running their stub, as a library and a CLI |
| [exav-qr](/subprojects/exav-qr/) | The payloads of the QR codes in images and in what holds them (archives, documents, PDFs), as a command, and the QR reader behind `--qr` |

## Libraries

| Crate | What it is |
|---|---|
| [exav-core](/subprojects/exav-core/) | The scanning engine: database parsing, pattern and hash matching, file typing, and the verdict model, to embed in a program |
| [exav-render](/subprojects/exav-render/) | Memory-safe decoders that turn raster and DICOM images (camera RAW previews included), PDF pages, DWG and DXF drawings, 3D models, electronic invoices, Word, Excel and PowerPoint files (with exav's Office engine), and older and open office documents (to XLSX, PPTX and DOCX) into something to draw, behind `@exav/viewer` and exav-imagehash; the text a reader sees in a document, for a scanner or a search; and the `exav-render` command, which draws pages and thumbnails into PNG files |
| [exav-x86](/subprojects/exav-x86/) | A decode-only x86-32 instruction decoder with no dependencies, checked against an independent decoder over real samples |
| [exav-update](/subprojects/exav-update/) | The signature-fetching library behind `--auto-update` |

The products' own packages are documented with them:
[exav-unpack](/unpack/rust/) and
[`@exav/unpack-wasm`](/unpack/wasm/) under Archive extraction,
[`@exav/viewer`](/viewer/) under File viewer. `exav`, the scanner's
binary, publishes no library: embed `exav-core` instead.

[Technical architecture](/project/architecture/) shows how they depend on each
other, and why each is a crate of its own.
