---
title: The exav-unpack crate
description: Bounded, memory-safe archive and container extraction in pure Rust with no unsafe code, member by member, with every format a Cargo feature.
---

**Bounded, memory-safe, pure-Rust archive and container extraction.** The
scanner's extraction layer, usable on its own.

The crate is `#![forbid(unsafe_code)]`. It extracts under one budget for the
whole tree, with panic containment per container walk;
[the safety model](/unpack/#the-safety-model) has the bounds, their
defaults and what stays outside them.

```bash
cargo add exav-unpack
```

The same crate ships the [`exav-unpack` command](/unpack/cli/), and
compiles to WebAssembly as [`@exav/unpack-wasm`](/unpack/wasm/).

## What makes it different from a bag of format crates

**It is never silently incomplete.** Content that is present but not decoded (an
unsupported codec, an encrypted member, damage part way) is reported, either as
a member with `unsupported` set and a reason, or as a `LimitHit` for the whole
container (a read error, a budget), never dropped. A stream that simply ends
early is different: the missing tail is absent, not hidden. Skipping the
`unsupported` members silently reintroduces exactly the failure this exists
to prevent.

**It opens containers most extractors decline.** Virtual disks (VHD, VHDX, QCOW2,
VMDK, VDI) are reconstructed to the guest disk, and the filesystems inside them (NTFS
through an MFT walk, FAT and exFAT through the cluster chain, ext2/3/4, HFS+, APFS) are
walked for files with their paths; SquashFS, cramfs, romfs and EROFS images, UDF,
WIM and Unix `compress` are handled natively. See
[Supported formats](/unpack/formats/).

**It survives adversarial archives.** ZIP members hidden from the central
directory, entries named with a trailing slash so tools discard them as folders,
members flagged encrypted that are not, an Android manifest given a compression
method that does not exist (Android reads it as stored): each is handled
because a live sample used it. See
[How it works](/unpack/how-it-works/).

**Decoders are validated against external implementations**, never against
themselves: a subtly wrong decoder produces plausible bytes rather than errors.
See [Validating a decoder](/unpack/how-it-works/#validating-a-decoder).

## Library

One call, `walk`, visits each member as it is produced, so nothing accumulates.
It reads its source by offset through a `ByteSource`: a slice in memory, or a
`source::BlockCache` over any `Read + Seek`, which holds a bounded amount of it.

```rust
use exav_unpack::{detect, walk, Budget, Limits, Member};

let data = std::fs::read("archive.zip")?;
let fmt = detect(&data).expect("recognised container");
let mut budget = Budget::new(Limits::default());

walk::<()>(fmt, &data, &mut budget, &mut |meta, content, _| {
    if let Some(reason) = meta.unsupported {
        // Content that is present but could not be decoded: surface it.
        eprintln!("{}: {reason}", meta.name);
    }
    match content {
        // Decoded whole.
        Some(Member::Bytes(bytes)) => println!("{}: {} bytes", meta.name, bytes.len()),
        // Decoded as it is read: read it, or leave it and the walk moves on.
        Some(Member::Stream(reader)) => match std::io::copy(reader, &mut std::io::sink()) {
            Ok(n) => println!("{}: {n} bytes", meta.name),
            Err(e) => eprintln!("{}: {e}", meta.name),
        },
        None => {}
    }
    None // return Some(_) to stop early
})?;
```

`Member::into_bytes` reads either kind whole, under the budget a member held in
memory has. `extract` is the collecting variant, returning a `Vec<Entry>`.

A file too large to read into memory is walked through a block cache:

```rust
let src = exav_unpack::source::BlockCache::new(std::fs::File::open("big.zip")?)?;
let fmt = detect(&src).expect("recognised container");
walk::<()>(fmt, &src, &mut budget, &mut |meta, _, _| {
    println!("{}", meta.name);
    None
})?;
```

A member's metadata comes before its content, and a visitor that does not read
a streamed member does not decode it. A ZIP is listed from its central directory,
and a tar from its headers with the data between them skipped. `MemberMeta::size`
is the decoded size the archive declares, where it declares one: declared, not
measured.

A ZIP's walk runs past its central directory: members with a local header and
no directory entry are visited too, after the directory's own.

`MemberMeta::reason_kind` says what kind of reason `unsupported` is (a
password, a method that is not decoded, damage, a limit and which one, ...), so
a caller need not read the words of the reason. `Budget::set_rasters(true)`
has a PDF's images described as pixels in `MemberMeta::raster` (width, height,
bits, color space, `/Decode`, predictor, or the CCITT or JBIG2 codec still on
the bytes): data only, for a consumer that reads them, such as exav-render's
QR search. With the `text-pdf` feature, `text::extract_pdf` also hands each
page to the caller's own drawing device, from the interpretation that makes the
text: `PdfPages` is told the file is open, `PdfDraw` gives a device for a page
and is told what of it was not read (`PageLacks`). `Budget::set_inline_images_read(true)`
says that the consumer reads those pictures, so that the walk does not report
a content stream that holds one as holding a picture that is not read.

Nested containers are walked by the `tree` module, the walk the scanner,
exav-grep and `exav-unpack -r` share. `Walker::run` goes down by itself and
hands every `Node` to a `Visitor`; `Cx::members` and `Cx::child` let a consumer
that scans in an order of its own enter one level at a time. `Typing` says
which reader opens an object, and `type_object` types one that is not a member;
`Hold` and `Large` say what is held of a member in memory and what becomes of
one too large to hold. `derive` finds the objects inside one that are not its
members (an appended ZIP, the payloads encoded in its text).
`Budget::set_unheld_lines` also hands over, for each message of a mail, the
lines no part holds, as a member named `headers` (`MemberMeta::unheld_lines`).
`source::open_source` makes a reader the source of a walk, held in memory or
read through a block cache, and `volume::ByteSpan` reads the parts of a
byte-split set (`x.7z.001`, `.002`, ...) as one source without copying them.

With the `dxf` feature, `exav_unpack::dxf` is the low layer of a DXF reader:
`Tags` reads group code and value pairs (ASCII or binary), `Records` groups them
by group code 0, `Parts` splits a record into subclasses, application groups and
extended data, and `Decoder` decodes strings in the drawing's code page. It
interprets nothing; exav-render's drawing model is built on it. As a container,
a DXF's members are the files it embeds, such as an OLE2FRAME's object.

With the `dwg` feature, `exav_unpack::dwg` is the low layer of a DWG reader, R13
to 2018, following the Open Design Specification for .dwg files: `Bits` reads
the bit codes, `Dwg` the sections (the classes, the object map and the raw
header variables, which are left to the reader), and `Dwg::object` any object
the map holds, with its extended data and common entity data. As a container, a
DWG's members are its preview images and the object each OLE2FRAME embeds
(`ole2frame-<handle>.ole`). A drawing whose objects cannot be read is reported
as not fully examined. A drawing before R13 (`pre_r13_version`) is walked by
`dwg::pre_r13` from AutoCAD 2.1 on: its members are the names of the drawings it
links to (`dwg-metadata`), and `dwg-damaged` when it is; an older one is one
unsupported `dwg-<version ID>` entry.

## Features

Every format is a Cargo feature, so you build only what you use:

```toml
# a ZIP-only extractor
exav-unpack = { version = "0.0.4", default-features = false, features = ["zip"] }
```

The defaults are `all-formats`, `decrypt` and `cli`.

| Feature | What it does |
|---|---|
| `all-formats` | Every extractor below, the PE packer emulator (`pe-emu`) included |
| `all-formats-no-emu` | Every extractor except `pe-emu`, for a deployment that will not follow control flow a file supplies. Not forwarded to `exav-core` or `exav` |
| `decrypt` | Decryption; pass passwords with `Budget::with_passwords(limits, passwords)` (see [Encryption support](/unpack/formats/#encryption-support)). Without it, encrypted content is reported, not decrypted |
| `checksums` | Lets a caller make a checksum mismatch an error (`Budget::set_verify_checksums`); by default the bytes are handed over regardless |
| `cli` | The [`exav-unpack` command](/unpack/cli/) |

The per-format features, which `all-formats` turns on:

```text
zip · gzip · tar · bzip2 · xz · zstd · lzip · lzma · lzw · lz4 · rpm · cab · chm · sevenz
rar · arj · arc · ace · lha · iso · ole · pdf · email · dmg · vhd · diskimage
fat · exfat · ext · ntfs · squashfs · cramfs · romfs · erofs · wim · upx · inno · nsis · ar · cpio · xar · uuencode · xdp · szdd
tnef · swf · binhex · lnk · partition · pyc · autoit · onenote · rtf
machofat · sfx · stuffit · alz · egg · hwp3 · zoo · ishieldz · ishieldcab · ishieldmsi · applesingle · pepack
javaclass · aimodel · screnc · base64scan · dxf · dwg · pictures · dicom · p7m · asar · pe-emu
```

Not formats, and not in `all-formats`: `text` (the `exav_unpack::text` module,
the text a reader sees in HTML and in the XML parts of Office and OpenDocument
files: html5gum's tokenizer and quick-xml), `text-pdf` (PDF's, through
hayro, see [exav-render](/subprojects/exav-render/#text), and the
`exav_unpack::pdf` module, which reads a PDF's links, outline, layers, notes,
form fields and structure as data), `brotli` (the `br` coding of
`exav_unpack::content_coding`; `pdf` turns it on) and `woff2` (a reader of WOFF2
fonts).

Others are parts that the features above and exav's other crates build on:

| Feature | What it does |
|---|---|
| `html`, `xml` | The `html` and `xml` modules: a page or a document as tokens, or as a bounded tree for XML |
| `icc` | The `icc` module: ICC colour profiles |
| `jpeg` | The JPEG decoder of a PDF's pictures and of exav-render |
| `offcrypto` | The `offcrypto` module: Excel workbooks saved with a password. `decrypt` turns it on |
| `zip-write` | The `zip_write` module, which writes ZIP files |
| `pdf-cmaps` | The predefined character maps of Chinese, Japanese and Korean fonts, to draw a PDF |
| `pdf-fonts-handed` | The substitutes of the 14 standard PDF fonts are given at run time instead of built in |

A ZIP member compressed with bzip2, LZMA, zstd or XZ also needs that codec's
feature (`bzip2`, `lzip`, `zstd`, `xz`); PPMd needs only `zip`. `diskimage`
covers the virtual disks that need reconstruction (VHDX, QCOW2, VMDK, VDI and
Android sparse images); `vhd` is
separate because the older format needs no decompressor. `pepack` is static
unpacking; `pe-emu` runs the stub, so it is its own switch (and turns `pepack`
on). `ishieldz` is InstallShield's `.z` archive, `ishieldcab` its `ISc(`
cabinet and `ishieldmsi` its setup executables (the MSI and the files beside
it). `p7m` is the signed and compressed CMS envelopes, and `dicom` the deflated
data set of a DICOM file. `ace` and `stuffit` only recognise their format and report it.
[Supported formats](/unpack/formats/) says what each covers.

Every name is forwarded through `exav-core` to the `exav` scanner, so each can
also be named on a `cargo build -p exav` line (see
[Feature flags](/scanner/reference/feature-flags/#smaller-builds)).
