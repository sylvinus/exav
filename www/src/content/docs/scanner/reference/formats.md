---
title: Supported formats
description: What the scanner recognises, which signatures apply to each file type, the containers and encodings it opens, how it handles encrypted content, and how that compares with ClamAV.
---

exav types each object by its content, never by its name, and runs the
signatures scoped to that type. If the object is a container, it opens it and
scans every member the same way, to any depth, under the
[limits](/scanner/reference/limits/). Anything it cannot fully examine is
reported `UNSCANNABLE`, `PASSWORD-PROTECTED` or `LIMITS-EXCEEDED`, never
`OK` (see [Never a silent clean](/scanner/concepts/design-principles/#never-a-silent-clean)).

Containers are opened by the extractor, [exav-unpack](/unpack/). Its
[Supported formats](/unpack/formats/) page has the codec-level detail; this
page is what the scanner does with each kind of file, and the
[file formats](/formats/) page has every format, with what the extractor
and the viewer do with it.

## File types

Every object, whatever its type, is matched against the body signatures with
no target (`Target:0`), the file hash signatures (`.hdb`, `.hsb`) and the YARA
rules. On top of that:

| Type | What the scanner does with it | Signatures that apply to it alone |
|---|---|---|
| PE (Windows executables and DLLs) | Reads the entry point, sections, imports, icons, version information and Authenticode signer (for block entries only; signatures are not verified); unpacks a packed file ([below](#packed-executables)) | `Target:1`; `EP`, section and `VI` offsets; section hashes (`.mdb`, `.msb`), import hashes (`.imp`), icons (`.idb`), signer block list (`.crb`); YARA `pe` and `dotnet` |
| ELF | Scanned as it is; a UPX-packed one is unpacked | `Target:6`, with `EP` and section offsets ([how](/scanner/reference/comparison-with-clamav/#targets)); YARA `elf` |
| Mach-O | A universal binary is split per architecture; each is scanned as it is, and a UPX-packed one unpacked | `Target:9`, with section offsets (`EP` does not resolve, as in clamscan) |
| OLE2 (legacy Office, MSI) | Every stream; VBA macros decompressed, Excel 4.0 (XLM) macros, `Ole10Native` payloads; encrypted Excel decrypted | `Target:2` |
| OOXML (`.docx`, `.xlsx`, `.pptx`) | Opened as the ZIP it is; told apart as Word, Excel or PowerPoint for `Container:`; encrypted documents decrypted | as for its members |
| PDF | Streams decoded through their filters (Flate, LZW, ASCII85, ASCIIHex, RunLength, Brotli; a filter given as a reference is followed, and the identity `/Crypt` is passed over), JavaScript and URI and launch targets collected, the document decrypted. Image streams (DCT, JBIG2, JPX, CCITT) are matched as stored; a stream with any other filter is reported. The header may follow up to a kilobyte of other bytes, and an object that does not end does not hide the ones after it. The bytes read again to follow an object that does not end, or a reference, count against `--max-extracted-bytes` | `Target:10` |
| HTML | A normalised view (entities decoded, lowercased, whitespace collapsed) and, for script, a normalised and a deobfuscated JavaScript view, and its `script` elements alone, deobfuscated; inline base64 assets extracted. A page, in UTF-16 too, is told by the tags ClamAV 1.5.5 types it by and the elements a browser renders, in its first 8 KiB; a text or GIF with one of ClamAV's tags further in gets the views of a page besides its own | `Target:3`, on the normalised view; `Target:3` and `Target:7` on its scripts |
| RTF | Both an HTML and a text view; embedded objects extracted | `Target:3` and `Target:7` |
| Email (MIME), MHTML | Every part decoded and scanned, the last part of a multipart nothing closed included, a base64 part read as far as it decodes, and a file uuencoded into a text part; a file is a message when it starts with `From `, `From: `, `Received: `, `Return-Path: `, `To: `, `Subject: `, `Message-ID: `, `Date: `, `Delivered-To: ` or one of a few more, as ClamAV types it (no MIME header needed), or by a header block with a MIME header (any first field, in any case), and it is typed before HTML; a MIME document with no mail envelope is a saved web page (MHTML); a multipart whose parts cannot be found is scanned as one part and reported | `Target:4`, on the raw message |
| Text, scripts | A normalised text view, and JavaScript views when the content looks like script; Script Encoder (`#@~^`) decoded; base64-encoded executables decoded ([below](#found-inside-other-files)) | `Target:7`, on the normalised view |
| Images | PNG, GIF, JPEG, TIFF, BMP; with the `image-hash` feature (on by default) also WebP, ICO, PNM, QOI, DDS, farbfeld, HDR, JPEG 2000 and JBIG2. Each is hashed as ClamAV's `sigtool --fuzzy-img` hashes it, or as it is shown where that gives no hash, up to twice `--max-object-bytes` of pixels (512 MiB at the default, as ClamAV; about 179 megapixels of RGB): past that the image has no hash. A JPEG, a TIFF and a camera RAW file are also containers ([below](#containers)): the pictures they store beside their own are members | `Target:5`; `fuzzy_img#` |
| SWF | Compressed movies (`CWS`, `ZWS`) decompressed and rescanned | `Target:11` |
| Java class | The constant pool's strings | `Target:12` |

`Target:8`, `13` and `14` are not implemented; signatures scoped to them do
not run. `HandlerType:` re-types an object and scans it again as the new
type, as in ClamAV. [Comparison with ClamAV](/scanner/reference/comparison-with-clamav/#targets)
covers the targets in detail.

### The text a reader sees

Beside its bytes, a document is matched through its visible text: the words
without the marks, tags, escapes or run boundaries, entities decoded, and each
link followed by where it goes (`label (target)`). That text is one more view,
which `Target:0` and `Target:7` signatures see, and `--detect phishing` judges
its links. It is the `text` [feature](/scanner/reference/feature-flags/),
off under `--clamav-compat`.

| Read in the default build | Read with an opt-in feature |
|---|---|
| Markdown (`.md`, `.markdown`), HTML, the XML parts of Word, PowerPoint (speaker notes included), Excel and OpenDocument files, the hyperlinks of a DOCX, PPTX or XLSX (each label with the target its `.rels` part gives, Word's `HYPERLINK` fields too), an email's headers (From, Sender, Reply-To, To, Cc, Bcc, Subject, Date, with display names and RFC 2047 words decoded), the targets of a PDF's links and actions, IFC models and other STEP files (names, descriptions, property values), DXF and DWG drawings (their hyperlinks too) | PDF, with the text under each link as its label (`text-pdf`); DOC, XLS, PPT (speaker notes included), RTF, Word 2003 XML, SpreadsheetML 2003, SYLK, flat OpenDocument (FODT, FODS, FODP, FODG), Numbers, Pages and Keynote (`text-office`) |

A document whose text is not all read is still scanned as bytes, and the scan
is `PARTIAL`, never `OK`: a text cut short, a drawing past a limit, and with
`text-office` an office document whose text cannot be taken out
(encrypted, past a limit that follows `--max-object-bytes`, damaged). Another document that does not parse has
no text view, and its bytes are scanned as any file's. A compound file
(`.doc`, `.xls`, `.ppt` and their templates) is read as an office document by
its extension only, so that an installer is not read whole to find out; one
that holds several documents (a Word document and a presentation, say) has the
text of each read.

In the default build a PDF's link targets are read from its objects, without
their labels, so `--detect phishing` judges what a target says by itself (a
host hidden behind a user name); with `text-pdf` it also judges a link
by the page text under its rectangle.

### QR codes

With `--qr` (off unless given; the `qr` [feature](/scanner/reference/feature-flags/)
is a default), the QR codes in an image are read: every format the viewer's
decoders read (PNG, JPEG, GIF, BMP, TIFF, WebP, JPEG 2000, JBIG2 and the
others), an image inside an archive or a document included, and the images
of a PDF (JPEG, raw pixels, CCITT, JBIG2 with its globals). An image that is
recognised and does not decode, and a PDF image whose dictionary or color
space (Lab, Separation, DeviceN) is not read, is not reported
clean: the scan is `PARTIAL` (unscannable) with the reason. A file that only
starts like a BMP, ICO, PNM, DDS, QOI or JPEG XL image, without the rest of
its header, is not an image. Each
payload is one more text view, which `Target:0` and `Target:7` signatures see,
and a web address in one is judged by `--detect phishing`. Off by default and
under `--clamav-compat`.

An image of more than `--max-qr-pixels`, whose reading takes longer than
`--max-qr-millis`, or that holds more than `--max-qr-codes` codes, makes the
scan `PARTIAL`: the codes it may hold were not all read.

Every picture a file holds is read, not the first only. The frames of a GIF,
of an animated PNG and of an animated WebP (each as it is shown, composed with
the frames before it) and the entries of an ICO or CUR file are read one after
the other, each as an image of its own under the limits above, up to
`--max-qr-frames` of them: a file with more makes the scan `PARTIAL`. The
pictures a JPEG, a TIFF or a camera RAW file stores beside its own are members
of it ([Containers](#containers)), and are read as any image is: the Exif
thumbnail and the pictures of a multi-picture JPEG, every directory of a TIFF
file, every preview of a camera file. A camera file is also developed from its sensor
data and searched, since a preview may be too small, or show something else. The
developer reads DNG, MRW, RAF, CR2, ORF and NEF files; of another camera file,
only the previews are searched.

A code may be drawn, not stored as a picture: made of cells, table squares,
shapes or characters, or of pictures drawn cropped, joined or turned. So each
page is also drawn whole, at 192 dots per inch or as large as `--max-qr-pixels`
allows, and searched as an image is. The release binaries and the
[Docker image](/scanner/guides/docker/) are built for it. A plain
`cargo install exav` is not, and needs two [features](/scanner/reference/feature-flags/): `text-pdf` for
the pages of a PDF and the layouts of a DWG or DXF drawing, and `office-draw`
for the pages, sheets and slides of Office files, older and OpenDocument formats
included. What cannot be drawn makes the scan `PARTIAL`.

Of a PDF page this covers filled shapes (rectangles
and paths with either fill rule, strokes and their dashes), the outlines of
glyphs and Type 3 glyphs, tiling patterns, the clips they are drawn under,
the appearance of annotations, and the pictures drawn inline in the content
(`BI ... ID ... EI`), which are read as the images of the file are: their
filters (Flate, LZW, ASCII hexadecimal and 85, run length) through the bounded
decoders of the file's own streams, their samples, CCITT data and JPEG or
JPEG 2000 files through the picture reader, under `--max-object-bytes`. The
layouts of a DWG or DXF drawing, model space first, are read the same way, each
counting as a page. Hidden layers are read as well as the shown ones. An
encrypted PDF is read when the empty password or one of the passwords the scan
tries opens it, as its user password or as its owner password. The text of a
DWG or DXF is drawn with the fonts of its [thumbnail](/scanner/guides/http/#thumbnails)
in a build with the `thumbnail` feature (the Docker image is one), and is left
out in another; its block characters (U+2580 to U+259F) are drawn as rectangles
in both, in cells half as wide as high and one MTEXT line pitch high, so that a
code typed with them is read.

A code can be too small on its page to be read at that size. Where a page of a
PDF, or a layout of a DWG or DXF, holds many small shapes of one size close
together, that place is drawn again by itself, four pixels to a module (three
when four would pass `--max-qr-pixels`), and searched too. The page is taken as
a person sees it, within its crop box. The shapes of a
page are bounded by `--max-qr-draw-ops`, the pages of a file by `--max-qr-pages`
and the cells of the grid a code is read in by `--max-qr-grid-cells`, besides
the pixels, the time and the codes above; past one the scan is `PARTIAL`.
Paint that is not modelled is said: a shape under a soft mask is drawn in its
colour, and a shape painted with a shading is not drawn, and the scan is
`PARTIAL` when either covers small shapes that may make a code; so it is for
an encrypted PDF that no password tried opens, for page content that cannot be
read, for an inline picture whose filter is not decoded or whose data does not decode,
for Type 3 glyphs or tiling patterns drawn inside each other more than 16
deep, and for a PDF that cannot be opened.

What is not read is said, and the scan is `PARTIAL` (unscannable): an inline
image of a PDF in a build without the PDF text reader, the frames of a JPEG
XL animation after the first, and the pages of a JBIG2 file after the first.
Formats with no reader here are not said, and their pictures not read: HEIF,
HEIC and AVIF (the main image and its thumbnails), PSD, ICNS, the cover
pictures of MP3, FLAC and MP4 files, the pictures of EMF and WMF files, the
icons of an executable, and a code drawn rather than stored as a picture in an
SVG, a web page or a text, or in a PDF, a DWG, a DXF or an Office file when the
build does not draw it (above).

## Containers

Every format exav-unpack opens is opened when scanning, and its members
scanned in turn:

- **Archives:** ZIP (every common method), 7z, RAR3 and RAR5, tar, CAB, CHM,
  ARJ, LHA, ZOO, ARC, ALZ, EGG, InstallShield `.z`, `ar`, cpio, xar, Electron's
  `asar`. A file an `asar` marks `unpacked` is kept beside the archive: the
  verdict is that of what the archive holds, and the other file is judged when
  it is scanned itself.
- **Compressed streams:** gzip, bzip2, xz, zstd, lzip, `.lzma`, LZ4, Unix
  `compress` (`.Z`), SZDD, KWAJ.
- **Packages:** RPM (scripts and payload). A ZIP behind other bytes (a stub, a
  header, padding) is opened when its end record agrees with where it starts.
- **Disk images:** ISO 9660 and UDF, Apple DMG, the virtual disks VHD, VHDX,
  QCOW2, VMDK and VDI and Android sparse images, reconstructed to the disk they
  hold, GPT, APM and MBR partition
  maps, and the filesystems inside them (FAT, exFAT, NTFS with its alternate
  data streams, ext2/3/4, HFS+,
  APFS), SquashFS, cramfs, romfs and EROFS images, WIM.
- **Documents:** OLE2, OOXML, PDF, RTF, HWP3, OneNote, Adobe XDP, Word and
  Excel 2003 flat XML.
- **Mail:** MIME (with yEnc attachments), Outlook messages and TNEF
  (`winmail.dat`) with their compressed RTF bodies, BinHex, uuencode, and the
  content of S/MIME signed or compressed envelopes (`.p7m`, `.p7z`; the
  signature is not checked). Outlook
  data files (PST, OST) are recognised and reported `UNSCANNABLE`.
- **Installers and self-extractors:** NSIS, SFX archives, AppImage, AutoIt scripts
  (compiled ones too), Inno Setup 5.1.5 to 7.1.0 (other versions, encrypted
  files and files in a separate `setup-1.bin` reported), InstallShield
  InstallScript cabinets, and InstallShield setup executables of 2009 and
  later (the MSI and the files beside it; the 2015 layout not under
  `--clamav-compat`).
- **Pictures:** JPEG (the Exif thumbnail, the pictures of a multi-picture
  file, any other JPEG stream in its segments or after its end), TIFF (every
  directory after the first, each as a TIFF file of its own) and camera RAW
  files (DNG, CR2, CR3, NEF, ARW, ORF, RW2, RAF, PEF, X3F, MRW, CRW...: every
  preview). A file with no picture besides its own has no member. The members,
  and the directories of a TIFF read to find them, count against
  `--max-members`, and the headers walked against `--max-matcher-bytes`. Not
  opened under `--clamav-compat`: ClamAV extracts none of them.
- **Other carriers:** shortcuts (LNK), Python `.pyc`, AI model files (pickle
  opcodes, never executed, in a `.npy` file or a zlib-compressed joblib model
  too, and safetensors headers), the deflated data set of a DICOM file, DXF and DWG drawings
  (their embedded objects and preview images; a drawing is not rendered). A
  DWG with a part that cannot be read is `UNSCANNABLE`, one with an encrypted
  VBA project `PASSWORD-PROTECTED`. A DWG of AutoCAD 2.1 to R12 is read too:
  it embeds nothing, names its linked drawings (R11 on), and one that is
  damaged or holds an entity of an unknown type is `UNSCANNABLE`; an older one
  is not read.

A set split into byte-numbered parts (`x.7z.001`, `x.7z.002`, ...) and met
inside one container is joined and scanned whole. RAR, ZIP and CAB volume sets
met there are not joined; a member continued in another volume is reported.
Next to each other on disk, or sent together to the daemon, they are: a RAR set
(`x.part1.rar`, `x.r00`), a ZIP set (`x.z01`, ..., `x.zip`) and a CAB set (each
cabinet's header names the next). Scanning one volume of such a set by name
scans the archive its siblings make as well, looked for in the same directory
among regular files (a symbolic link is not a sibling). The daemon does not look
for siblings: give it the directory, or the parts together.

### Found inside other files

Some payloads are not announced by the file that carries them. exav looks for
them in every object:

- **Executables and archives at an offset.** A PE, ELF or Mach-O image, or a
  ZIP, gzip, bzip2, xz, 7z, RAR, ARJ or CAB archive, found inside another file
  (appended to an image, embedded in a document) is carved and scanned in its
  own type: up to 16 images of each kind and 32 archives per object
  (`--max-carved-executables` and `--max-carved-archives`). A ZIP signature
  with nothing to read behind it is not counted. An object holding more is
  reported `LIMITS-EXCEEDED` unless something is found, and the other members of
  its container are still scanned. In a self-extractor, a packed program or an
  installer, the archive or data its members come from is read as those members,
  not carved, and does not count toward these limits; what follows its end is
  carved.
- **Base64.** A base64-encoded executable, archive (ZIP, gzip, bzip2, xz, zstd,
  7z, RAR, CAB), Windows shortcut, PDF or disc image in a text file (a PE in a
  PowerShell one-liner, a ZIP in an `atob` string) is decoded and scanned. In
  HTML and flat-XML Office documents, every `data:` URI (base64 or
  percent-encoded) and the base64 assets are decoded too. A text file is one with a stretch that is
  mostly text, sampled from its start to its end. Up to 8 executables or
  archives, from 64 runs that start like one, are decoded in a text file, and 256
  assets in a page (`--max-base64-payloads`, `--max-base64-runs` and
  `--max-page-assets`); a file with more is reported `LIMITS-EXCEEDED` unless
  something is found. `--no-decode base64` turns it off (see
  [Detection](/scanner/reference/cli/#detection)).
- **A message.** A text file or binary data that holds two header lines of a
  message close together (`MIME-Version:` then `Content-Type:`, `From:` then
  `Content-Type:`, and a few more pairs, within a window of a thousand or two
  thousand bytes) is read as a message from the start of its header block, as
  ClamAV reads it, wherever the pair is in the file; in a page of HTML only
  when the pair ends in its first kilobyte. A file of a type of its own is not
  read so. This also holds under `--clamav-compat`.

### Packed executables

| State | Packers |
|---|---|
| **Unpacked, per format** | UPX, every method, on PE, ELF and Mach-O (a UPX-packed DOS executable is typed and reported `UNSCANNABLE`, not unpacked); MPRESS, by running ClamAV's own `.cbc` unpacker on exav's bytecode interpreter, so only with `bytecode.cvd` loaded |
| **Unpacked by running the stub** | ASPack, Petite, FSG, NsPack, MEW, Upack, WWPack, PESpin, Yoda's Cryptor, and anything else that looks packed, under a bounded x86 interpreter that captures the image the stub rebuilds ([PE stub emulation](/scanner/concepts/pe-emulation/)) |
| **Reported `UNSCANNABLE`** | A file whose packer exav identified but could not unpack, and one whose stub stopped part-way. A file sent to the emulator only because of its shape is scanned as it is if nothing comes out |
| **Reported, never unpacked** | VMProtect, Themida/WinLicense, Enigma: virtualizers; the functions they virtualize cannot be recovered, and the rest of the image is not unpacked |

The unpacked image is scanned as a PE of its own, and what the bytecode
signatures unpack is scanned too.

## Size: what is read as it goes, and what is read whole

[Which formats the extractor reads as it goes](/unpack/formats/#size-what-is-read-as-it-goes-and-what-is-read-whole)
(ZIP, tar, 7z, WIM, xar, disk images and the filesystems in them, and more) is
on its page. In the scanner, a stored member past `--max-object-bytes` (a
stored ZIP member, a tar member, any member that is a range of its container)
is scanned where it lies, through the container's block cache. Any other
member or file in a filesystem past it goes to a
[spill file](/scanner/reference/cli/#buffering-a-stream-spill) and is scanned
from there, or, with spilling off, is
[decoded again](/scanner/concepts/streaming-memory/#decoded-again) where a read
needs it. A file stored
compressed in a filesystem is read a unit at a time: a compression unit of
NTFS, a block of HFS+ and APFS (decmpfs), an extent of EROFS. A decmpfs file
kept in its attribute is one unit, decoded whole under that limit and reported
past it, and an EROFS file whose tail is in the packed inode is reported; the
walk goes on.

Every format the extractor reads whole (PDF and ARJ, among others) is
reported `LIMITS-EXCEEDED` when larger than `--max-object-bytes`
(256 MiB by default), and its members are not scanned. Raise the limit where
such files are expected. A member past the limit that such a format decodes
whole is left out, and the other members are still scanned.

For what a scan holds, and what needs disk, by kind of input, see
[Streaming & memory](/scanner/concepts/streaming-memory/#can-a-file-be-larger-than-the-ram).

A file of any size is scanned through a block cache rather than loaded. The
checks that parse an object whole (a PE's structure, YARA's `pe`, `elf` and
`dotnet` modules) read its image, a PE's headers and sections up to the end of
the last one, and apply while that image is within `--max-object-bytes`; past
it, an object one of them applied to is reported `LIMITS-EXCEEDED` unless
something is found. A small executable with a large overlay gets them all. See
[Limits and tuning](/scanner/reference/limits/).

## Encryption and passwords

exav decrypts ZIP (ZipCrypto, WinZip AES), 7z, RAR3 and RAR5, PDF, encrypted
DMG, legacy Excel and OOXML Office documents, and ARJ's garbled and GOST-40
members. The
[schemes](/unpack/formats/#encryption-support) are listed with the extractor.

It tries, in order (a PDF's empty user password goes first):

1. each `--passwords` (repeatable, or comma-separated in `EXAV_PASSWORDS`);
2. the lines of the `--passwords-from` file, kept verbatim, so a password may
   hold commas or spaces, and stays out of process listings;
3. the passwords of any ClamAV `.pwdb` database in the signature directory
   (cleartext or hex-encoded entries);
4. the built-in ones: `infected`, `virus`, `malware`, `password` and `123456`
   for ZIP, RAR and ARJ (the malware-sharing convention), and `VelvetSweatshop`
   (Excel's no-prompt default) and the empty password for Office.

Duplicates are dropped. Content still encrypted after that is reported
`PASSWORD-PROTECTED`, never scanned as ciphertext and called clean. That
covers a wrong or missing password, and the schemes exav detects but does not
decrypt: RAR 2.0's own cipher, PKWARE Strong Encryption, encrypted ALZ and EGG
members, ARJ GOST-256, encrypted legacy Word `.doc`, encrypted OpenDocument
files, S/MIME and PGP encrypted mail, rights-managed Office files and messages
(`.rpmsg`), and LUKS, BitLocker and Apple Encrypted Archive images.

Decryption needs the `decrypt` feature, on by default, and ARJ's the `arj`
feature (see [Feature flags](/scanner/reference/feature-flags/)). Without them,
that content is reported `PASSWORD-PROTECTED`.

## What is reported instead of scanned

A container or codec exav recognises but does not decode is reported
`UNSCANNABLE` rather than scanned as opaque bytes: ACE, StuffIt, Inno Setup
before 5.1.5 and from 7.1.1 (and an Inno file kept in a separate `setup-1.bin`),
the files of an InstallScript cabinet set that lie in
another cabinet than the one scanned, lrzip, ZPAQ, UHARC, FreeArc, lzop, Apple
Archive, Outlook data files, signed or compressed binary PGP messages, XFS,
btrfs, LVM and Expert Witness (E01) images, the files that PyInstaller and .NET
single-file programs carry, and a few codecs inside formats exav otherwise opens (ZIP methods 10,
94, 96 and 97, RAR 1.5 and 2.x compression, WIM LZMS, and others). The
extractor's [complete gap list](/unpack/formats/#the-complete-gap-list) has
every one and why it is open.

A format left out of a custom build is reported the same way.

## Under `--clamav-compat`

[`--clamav-compat`](/scanner/reference/cli/#clamav-compatibility) holds the
scanner to what stock ClamAV opens, so a differential run compares like with
like. It leaves these unopened, scanning the file as it is:

- `ar` and lzip archives, Inno Setup installers, InstallShield setup
  executables of 2015 and later;
- the formats ClamAV does not open: ZOO, StuffIt, ACE, ARC, lz4, zstd, lrzip and
  WIM archives, InstallShield cabinets (`ISc(`) and `.z` archives, AppleSingle
  and AppleDouble, the filesystem images (ext, FAT, NTFS, exFAT, SquashFS,
  cramfs, romfs, EROFS), `.lnk` shortcuts, `.pyc` files, Java classes, AI models,
  KWAJ files, and the SZDD files ClamAV rejects (a nonzero tenth byte or a mode
  other than `A`);
- the formats ClamAV has no type for: the virtual disks (VHD, VHDX, QCOW2,
  VMDK, VDI), Android sparse images, RPM, Unix `compress` (`.Z`), lzma-alone
  files, `asar` archives, DICOM files, signed envelopes, DXF and DWG;
- formats exav recognises only to report them: PST, ZPAQ, UHARC, FreeArc, lzop,
  Apple Archive, XFS, btrfs, LVM and E01 images, PGP messages, `.rpmsg`, and
  LUKS, BitLocker and Apple Encrypted Archive images;
- gzip, bzip2 and xz streams, and ELF and Mach-O images (thin and universal),
  stapled behind another file, and a PE stapled behind anything but a PE (ZIP,
  7z, CAB, RAR and ARJ behind a file, and a PE behind a PE, stay on);
- UPX on ELF and Mach-O (UPX on PE stays on);
- base64 payloads;
- the pictures stored in JPEG, TIFF and camera RAW files ([Containers](#containers));
- the image formats beyond PNG, GIF, JPEG, TIFF and BMP.

DMG stays on: ClamAV opens it. A format ClamAV opens for some codecs only (ZIP,
7z, EGG, DMG, xar) stays on for all of them, so a compat run can find a member in
one of those that clamscan cannot read.

The PE unpackers stay on: compat narrows what is opened to compare with
ClamAV, not the unpacking of executables.

## Compared with ClamAV

Which formats ClamAV opens and exav does not, and the reverse, is in
[Comparison with ClamAV](/scanner/reference/comparison-with-clamav/#formats-and-unpacking).
