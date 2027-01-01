---
title: Comparison with ClamAV
description: How exav relates to ClamAV, covering compatibility, memory and large files, performance, signature and format support, security posture, and licensing.
---

exav reads ClamAV's signature formats and speaks its wire protocol, so comparison
is a natural question. This page goes by theme, from philosophy down to detail,
rather than as a scoreboard. Where the engines differ, it is usually by design.

## The two engines

ClamAV is a mature open-source engine written mostly in C, with a large curated
signature database maintained by Cisco/Talos and two decades of production use.

exav is a young reimplementation of the scanning engine in Rust. It brings no
signatures of its own and runs the ecosystem's, and it focuses on the engine:
memory safety, no runtime code generation, a lean dependency tree, and verdicts
that never hide an incomplete scan (see
[Design principles](/scanner/concepts/design-principles/)).

## Compatibility

- **Loads existing signature databases.** `.cvd`/`.cld` containers and the loose
  formats (body, logical, hash, section-hash, import-hash, container-metadata,
  bytecode, YARA, icon, allowlist, ignore, phishing and password databases) load
  from a directory or container. See [Signatures](/scanner/guides/signatures/).
- **Speaks the `clamd` wire protocol.** Run exav's daemon on `clamd`'s socket and
  `clamdscan`, milters and clamd client libraries keep working, with the
  differences below.
- **Prints `clamscan`'s output and exit codes.** `PATH: Signature FOUND` /
  `PATH: OK`, and `clamscan`'s exit codes plus `3` for an incomplete scan (see
  [exit codes](/scanner/reference/verdicts/#process-exit-code)). The flags are exav's
  own: a `clamscan` flag exav lacks is refused at startup rather than ignored.
  See [Migrating from ClamAV](/scanner/guides/migrating-from-clamav/) and the
  [ClamAV flag matrix](/scanner/reference/clamav-flag-matrix/).

Differences to know before swapping a socket (see
[on the clamd wire](/scanner/reference/verdicts/#on-the-clamd-wire)):

- **`INSTREAM` has no 100 MB default limit.** clamd defaults `StreamMaxLength` to
  100 MB and refuses a larger stream; exav accepts one up to `--max-spill-bytes`
  (2 GiB by default) unless you set `--max-input-bytes`. `--max-spill-bytes` is
  the direct translation of `StreamMaxLength`; `--max-input-bytes` is the scan
  policy that applies to local files too.
- **A stream past the budget is scanned as far as it was held.** clamd replies
  `INSTREAM size limit exceeded. ERROR` and closes; exav scans the bytes it kept
  and replies `stream: <reason> LIMITS-EXCEEDED ERROR` unless they hold a
  detection. A client matching clamd's exact string will not recognise it; the
  verdict class is the same.
- **`STREAM` is not implemented and `SHUTDOWN` is refused** unless
  `--allow-shutdown` is set. See the [daemon guide](/scanner/guides/daemon/).
- **Some detection names differ.** Outside
  [`--clamav-compat`](/scanner/reference/cli/#clamav-compatibility), a signature from an
  unofficial database has no `.UNOFFICIAL` suffix, and a few heuristics use
  exav's own names ([details](#heuristic-alerts)). A client that filters on
  exact names should check them.

## Memory & large files

ClamAV reads a file over about 2 GB, scans none of it, and reports `OK`
(measured with clamscan 1.4.6, with `--max-filesize=0 --max-scansize=0` too).

exav gives every file the full engine. One up to `--max-object-bytes` (256 MiB
by default) is held in memory; a larger one is read through a block cache
(`--object-cache-bytes`, 32 MiB by default). The few checks that parse a file
whole, such as a PE's structure when its image is past that limit, do not run,
and a file they applied to is reported `LIMITS-EXCEEDED`
unless something is found, never `OK`. See
[Streaming & memory](/scanner/concepts/streaming-memory/).

## Performance

Both engines are bound by the same signature-matching work. exav's core is an
anchor-index pass plus cheap hash lookups, checked for correctness by
[differential testing](/scanner/concepts/differential-testing/) against ClamAV. Loading
a raw database builds the signature index, which costs time and memory; the
[prebuilt `.exavdb`](/scanner/guides/prebuilt-database/) moves that cost off the
scanning hosts, and the resident [daemon](/scanner/guides/daemon/) pays the load once.

### A measurement

`clamscan` and `exav` scanned the same 5,705 samples (1.54 GB, every
MalwareBazaar file of a local corpus up to 1 MiB: PE, ELF, Office documents,
PDF, scripts, archives and disk images), each as one process on one core, with
the signatures `freshclam` keeps (ClamAV 1.4.3, `main`, `daily` and `bytecode`)
and the files in the page cache. The start, which loads the signatures, is
timed on one small file and taken off. Each figure is the median of three runs.

| | Start | Scan | Files/s | MB/s | CPU time | Peak memory |
|---|---|---|---|---|---|---|
| `clamscan` | 8.7 s | 1,432 s | 4.0 | 1.1 | 1,350 s | 1.3 GB |
| `exav` | 17.6 s | 339 s | 16.8 | 4.5 | 328 s | 1.5 GB |
| `exav --clamav-compat` | 16.1 s | 328 s | 17.4 | 4.7 | 318 s | 1.5 GB |

exav scans about 4 times faster here, in wall time and in CPU time alike.
`--clamav-compat` is the row that does no more work than ClamAV does (its
limits, its unpackers, no extra decoders), and it is no slower. Loading the
raw signatures takes twice as long as `clamscan`'s start; from a prebuilt
[`.exavdb`](/scanner/guides/prebuilt-database/#what-it-costs) it takes a second
or two.

What this is not: one machine (3 cores, arm64), one corpus (malware, not
typical files), one signature set, one thread. It says nothing about the
daemons, which scan in parallel, nor about large files, since the set was kept
small enough to stay in the cache. Two runs were stretched by hours of wall
time by a pause of the virtual machine, with their CPU time unchanged, which is
why the medians are taken. `scripts/bench-speed.sh` runs it again on any corpus.
The detection counts differ (1,143 files for `clamscan`, 1,381 for exav, 1,305
under `--clamav-compat`): the count is not what is measured here, and
[differential testing](/scanner/concepts/differential-testing/) is what
compares what each finds.

Wildcard-signature verification does not backtrack. A body's token program is
run as a simulation over reachable position intervals, so an unbounded gap costs
one interval expansion instead of a search per length. Highly repetitive input
(large obfuscated JavaScript against wildcard-heavy logical signatures is the
classic case) keeps the interval set small, so those scans finish. Only a set
that grows past about a million intervals stops, and the scan is then
`LIMITS-EXCEEDED`.

## Signature & format support: what's missing, what's added

exav loads every signature in the official databases and in the third-party
feeds listed [below](#signature-format-coverage); a few rare file extensions are
not loaded
([details](#database-extensions)). The interesting part is the difference on
each axis. (For the catalogue see [Supported formats](/scanner/reference/formats/) and
[Signatures](/scanner/guides/signatures/).)

| Area | Where exav falls short | Where exav goes further |
|---|---|---|
| **Signature types** | `.cat`, `.ioc`, `.sdb`, `.zmd` and `.rmd` files are not loaded; none is in the official database ([details](#database-extensions)). | Every line of the official databases and of the third-party feeds tracked here loads ([details](#signature-format-coverage)). A line exav cannot load is skipped and counted (the `-v` summary's `Unsupported sigs skipped`). |
| **Bytecode (`.cbc`)** | Part of ClamAV's host API is implemented; the rest are stubs returning fail-safe values, so a program depending on one could diverge from ClamAV. Every shipped program runs to completion, stub use is rare, and each use is recorded. | Runs on an interpreter with no JIT, removing the code-execution class that has affected a C/JIT bytecode VM. The unpackers ClamAV ships as bytecode, such as MPRESS, run too. |
| **Signature scope (`Target:`, TDB)** | Most `Target:` values ([details](#targets)), and every TDB attribute any engine implements. A signature with a constraint exav cannot evaluate is refused and counted ([details](#signature-metadata-tdb-attributes)). | none |
| **YARA** | none | Seven modules work (`pe`, `elf`, `dotnet`, `math`, `hash`, `string`, `time`); rules importing another (such as `macho`, `dex` or `cuckoo`) are rejected per rule and counted, so one unsupported rule cannot drop a feed. Matching is cross-checked against `yara-x`. No wasmtime or Cranelift behind it. In ClamAV no module works; even `pe` fails to load. |
| **Archive codecs** | none | ZIP members compressed with LZMA, zstd, XZ, PPMd, Shrink or Reduce are decoded (ClamAV reads stored, Deflate, Deflate64, bzip2 and Implode). Members whose sizes are deferred to a trailing data descriptor are carved and scanned. |
| **Container formats** | none | Virtual disks ClamAV does not open: VHD, VHDX, QCOW2 (compressed clusters included), VMDK (sparse and streamOptimized, as inside an OVA), VDI and Android sparse images, reconstructed to the guest disk and rescanned, with the filesystems inside them (NTFS, FAT, exFAT, ext2/3/4, HFS+, APFS). Also `asar`, AppImage, SquashFS, cramfs, romfs, EROFS, UDF, WIM, KWAJ, LZ4, ARC and Unix `compress` (`.Z`). |
| **Decryption** | none | ZIP, 7z and RAR3/RAR5 (encrypted headers included), encrypted DMG, PDF and Office are decrypted with the password pool and the built-in passwords ([details](/scanner/reference/formats/#encryption-and-passwords)). What stays encrypted, PKWARE Strong Encryption included, is reported `PASSWORD-PROTECTED`; ClamAV returns `OK` for an encrypted archive unless `--alert-encrypted-archive` is passed. |
| **PE unpacking** | none | UPX is unpacked by a decoder, and the result is rebuilt in ClamAV's layout so ClamAV hash signatures over its rebuilt image match. Everything else that looks packed has its stub run under a bounded x86 interpreter ([how](/scanner/concepts/pe-emulation/)); ClamAV ships a hand-written unpacker per family. |
| **PE trust** | Authenticode is parsed and matched against a block list (`.crb` block entries; trust entries are ignored). Signatures are not verified, and a file is never trusted for being signed. | none |
| **Heuristics** | A few of ClamAV's default-on heuristics are missing, all per-family detection content written as engine code ([details](#heuristic-alerts)). Deep PDF-JavaScript analysis and VBA-stomping detection are partial; the static scorer is a hand-weighted baseline, not a trained classifier. | Opt-in heuristics of exav's own: TLSH fuzzy hashing, the static scorer, packer names and suspicious import sets (`--detect exav-heuristics`, `--detect packed`). |
| **Updating** | No `.cdiff` patching, no DNS `TXT` version probing, no database signature (`dsig`) verification: full downloads only. `freshclam` or `cvdupdate` fetch the official database; `--auto-update` fetches from a mirror you run ([details](/scanner/guides/signatures/)). | A prebuilt [`.exavdb`](/scanner/guides/prebuilt-database/) compiles a large set once and loads quickly everywhere, hot-reloading in the daemon. |
| **Signature content** | exav ships no signatures; it runs ClamAV's. | none |

### Silent false negatives

A silent false negative is clamd detecting malware where exav returns `OK`, as
opposed to exav returning `UNSCANNABLE`, `PASSWORD-PROTECTED` or
`LIMITS-EXCEEDED`, which misses the name but still warns. The differential
harness counts the two separately (`FN` and `CAREFUL_FN`). A dated run and its
results are in the repository's
[`docs/COMPARISON_NOTES.md`](https://github.com/sylvinus/exav/blob/main/docs/COMPARISON_NOTES.md).

A silent false negative is a bug: please
[open an issue](https://github.com/sylvinus/exav/issues). If crafted input can
make exav skip content or crash, report it privately as a
[vulnerability](/project/security/#reporting-a-vulnerability).

## Evidence for what ClamAV does not open

Each container, codec and decryption claim above was checked by scanning a
container of the format with the EICAR test file inside: detection proves the
container was decoded and walked, while recognising the type proves nothing.

VDI, Android sparse, `asar` and AppImage were measured with ClamAV 1.4.6 and a
hash signature that only an extracted file matches: it opens none of the four. A
ZIP stored in one piece inside them is still found, as in any other file.

ClamAV has no support for NTFS, FAT12/16/32, VHD, VHDX, QCOW2 or VMDK: no file
type is defined for any of them, and images containing EICAR came back clean. It
walks an MBR partition table but logs the partition as "potentially unsupported";
the only in-partition filesystem it models is HFS+.

ClamAV has a UDF parser and it engages (`Matched signature for file type UDF`),
but across 13 generated images (four `mkudffs` revisions, three media types, two
block sizes, and a `genisoimage -udf` image) it extracted nothing, failing at the
volume descriptors each time. Its UDF magic is also registered only for offsets
0 to 32768, so hybrid ISO9660+UDF media goes down the ISO path.

ClamAV registers the ISO9660 magic at a wildcard offset, so any file with an ISO
descriptor anywhere inside is parsed as an ISO. A virtual disk wrapping an ISO
therefore appears to be handled, but the disk format itself is never decoded.

exav reports differencing disk images rather than skipping them, and reads NTFS
through an MFT walk (data runs, `$ATTRIBUTE_LIST` fragmentation, LZNT1
compression, and deleted-but-resident records a directory walk cannot see).

**Adversarial ZIP handling**
- Members present as local headers but absent from the central directory, the
  classic way to hide a payload from a tool that trusts the index.
- Members named with a trailing slash, which ZIP tools discard as folders while
  the JVM loads them as classes.
- Members flagged encrypted that are not: a packer sets the bit on every member
  because Android's ZIP reader ignores it. exav scans the bytes when they match
  the member's CRC-32, and still reports the member.
- An encrypted ZIP appended to a picture or document, opened by archive tools
  through its trailing directory, is reported `PASSWORD-PROTECTED`.

exav also ships [`exav-grep`](/subprojects/exav-grep/), a grep over the same
recursive extraction the scanner uses.

## Security posture

- **Memory-safe Rust.** exav's own scanning, extraction and emulation crates are
  `#![forbid(unsafe_code)]`. The remaining `unsafe` is the daemon's libc calls
  and code inside dependencies, some of them decoders
  ([inventory](/project/dependencies/)). This rules out the classic C parser
  and integer-overflow code-execution bugs in exav's own code.
- **No runtime code generation.** Bytecode and YARA run on interpreters, so there
  is no writable and executable memory at scan time.
- **A WASM build.** The whole engine compiles to a WASI module, so untrusted
  signatures can be loaded with no host access (see
  [WASM sandbox](/scanner/guides/wasm-sandbox/)).
- **No silent clean.** An incomplete scan is reported `LIMITS-EXCEEDED`,
  `UNSCANNABLE` or `PASSWORD-PROTECTED` (see
  [design principles](/scanner/concepts/design-principles/#never-a-silent-clean)).

## How to read the gaps

exav is younger than ClamAV and does not match it everywhere. Most gaps below
show up as `UNSCANNABLE`, `LIMITS-EXCEEDED` or a counted skip: a gap costs
coverage, not a false all-clear. The exceptions are detections exav does not
implement (the [heuristics](#heuristic-alerts), and the `Target:` values
[below](#targets)): there
a file gets `OK` where ClamAV would alert. A signature with a constraint exav
cannot evaluate is refused rather than loaded without it, since that would make
it fire more broadly than the format allows. See the [roadmap](/project/roadmap/)
and [Verdicts & exit codes](/scanner/reference/verdicts/).

## Gaps by area

Compared against ClamAV 1.4.3 and 1.5.3. Gaps come in two shapes: capability gaps
(a file ClamAV decodes and exav does not) and coverage subsets (API and table
subsets where the shipped database has so far used only the implemented part).

### Formats and unpacking

Measured with ClamAV 1.4.3 and 1.5.3. Where a container could hold the EICAR
test file, it was scanned with it inside; otherwise its members were extracted
with a third-party tool, hashed into a signature database, and the untouched
container scanned. For everything exav does not decode, see the
[complete gap list](/unpack/formats/#the-complete-gap-list).

**Neither engine opens these.** ClamAV answers `OK` for each, and exav says the
members went unexamined.

| Format / codec | ClamAV | exav |
|---|---|---|
| ACE | No support: 200 members of a real ACE went unextracted | `UNSCANNABLE` |
| StuffIt / StuffIt X | No support: real `.sit` and `.sitx` unextracted | `UNSCANNABLE` |
| ZIP method 10 (DCL Implode) | Enumerates the entry, then `unsupported method (10)` | `UNSCANNABLE` |
| ZIP methods 94 / 96 / 97 (MP3, JPEG, WavPack) | No support | `UNSCANNABLE` |
| PKWARE Strong Encryption | No support | `PASSWORD-PROTECTED` |
| WIM LZMS resources | No support for WIM at all: no `CL_TYPE_WIM`, all four test images clean | `UNSCANNABLE`; other WIM resources are decoded |

Not measured, and likely a gap: RAR 1.5 and 2.x compression, which ClamAV's
UnRAR-derived RAR support reads.

**Both decode these**, or ClamAV types them. This comes from checking exav
against ClamAV's own `CL_TYPE_*` enumeration rather than a hand-assembled list;
`clamscan --debug` reports dedicated submodules for EGG, ALZ and HWP, all on by
default.

| Format | ClamAV | exav |
|---|---|---|
| **EGG** (ESTsoft, Korean) | Decodes store, deflate and bzip2 blocks; LZMA, AZO, solid archives and encrypted members are not read (`LZMA decompression not yet supported`); `Heuristics.Encrypted.EGG` shows members are parsed deeply enough to detect encryption | Decodes (store/deflate/bzip2/LZMA/AZO) |
| **ALZ** (ESTsoft, Korean) | Decodes; magic added at flevel 210 | Decodes (store/bzip2/deflate) |
| **HWP3** (Hangul Word Processor) | Decodes, with its own scan-option bit, `MAX_RECHWP3` and `--max-rechwp3` | Decodes (deflate body) |
| CAB Quantum | Decodes | Decodes |
| **InstallShield MSI** | `CL_TYPE_ISHIELD_MSI`, types and handles | Opened: the MSI and the files beside it are scanned. The 2015 layout, which clamscan does not open, is opened too, except under `--clamav-compat` |
| **CRYPTFF** | `CL_TYPE_CRYPTFF`, types and handles | Decodes (16-byte header, content flipped) |

EGG and ALZ matter for Korean-language targets, where ALZip is common; HWP3 is
the Korean government's standard document format and a recurring spear-phishing
carrier. SZDD is decoded regardless of layout; ClamAV accepts it only when the
tenth byte is zero and reports "not supported" otherwise. PDF `DCTDecode`,
`CCITTFax`, `JBIG2` and `JPXDecode` streams are decoded by neither: the raw
stream is matched as stored.

**ClamAV does not recognise these.** A format with no detection is the weaker
failure: the file is scanned as whatever it types as, its members are never
reached, and the scan can come back clean.

| Format | ClamAV | exav |
|---|---|---|
| Inno Setup | No support: stops at "Recognized MS-EXE/DLL", 71 members unreached | Decoded from 5.1.5 to 7.1.0; other versions `UNSCANNABLE` |
| InstallShield `.z` archive | No support | Decoded |
| ext2/3/4, exFAT, SquashFS, cramfs, romfs, EROFS | No support | Decoded |
| ZOO | No support | Decoded |
| VHD, VHDX, QCOW2, VMDK, NTFS, FAT, HFS+, APFS | No support | Decoded |
| VDI, Android sparse, `asar`, AppImage | No support | Decoded |
| InstallShield InstallScript cabinet | No support | Decoded (files in other cabinets of a set reported `UNSCANNABLE`) |
| AppleSingle / AppleDouble | No support | Decoded |
| The pictures stored in a JPEG (Exif thumbnail, multi-picture file), a TIFF (its other directories) and a camera RAW file (its previews) | Typed as one graphic, the pictures inside are not extracted | Each is a member, scanned as a file of its own |
| lrzip | No support | Recognised, reported `UNSCANNABLE` |
| lz4, zstd, ARC | No support | Decoded |
| `.lnk`, `.pyc`, Java class, pickle and safetensors members | Typed, nothing extracted | Strings or body scanned |
| 7z BZip2, Deflate and Delta | `cli_7unz: unsupported` | Decoded |
| ZIP methods 1, 2, 14, 95, 98 | `unsupported method` | Decoded |

[Evidence for what ClamAV does not open](#evidence-for-what-clamav-does-not-open)
has the disk image measurements.

ClamAV natively unpacks 10 PE packer families. exav unpacks one of them with a
decoder (UPX) and the other nine by
[running the stub](/scanner/concepts/pe-emulation/), which also reaches packers nobody
has written a decoder for, MPRESS among them. ClamAV unpacks MPRESS only
through a bytecode program in its signature database, which exav runs too.

Two naming traps:

* **MPRESS, SUE and Yoda's Protector have no native unpacker in ClamAV.** They
  are covered by PUA packer signatures in the optional `.?du` databases, and
  MPRESS also by that bytecode unpacker.
* **`yC` is Yoda's Cryptor, not Yoda's Protector.** ClamAV unpacks the former and
  only detects the latter.

### Bytecode host APIs

exav implements part of ClamAV's bytecode host-API table; the rest are
fail-safe stubs, and every shipped program has so far run to completion on the
implemented part. The per-group list is in
[`docs/BYTECODE.md`](https://github.com/sylvinus/exav/blob/main/docs/BYTECODE.md).

### Signature metadata (TDB attributes)

A logical signature's Target Description Block narrows when it may fire. The
format names nineteen attributes; exav evaluates all ten that any engine
implements, and the other nine have never been implemented anywhere.

| Evaluated | Not evaluated |
|---|---|
| `Target`, `Engine`, `FileSize`, `Container`, `IconGroup1`, `IconGroup2`, `EntryPoint`, `NumberOfSections`, `HandlerType`, `Intermediates` | `SectOff`, `SectRVA`, `SectVSZ`, `SectRAW`, `SectRSZ`, `SectURVA`, `SectUVSZ`, `SectURAW`, `SectURSZ` |

The nine `Sect*` attributes parse into fields nothing reads, and ClamAV drops a
signature that uses one; exav does the same. None occurs in any official or
tracked third-party database. (Not to be confused with the `SEn:` subsignature
offset, which is live and [implemented](#signature-format-coverage).)

Three of the ten mean something other than their names suggest, established by
probing clamscan with single-signature databases:

- **`HandlerType:` is an action, not a condition.** When the rest of the
  signature holds, the file is re-typed and rescanned as the named type, and the
  signature itself never alerts. It is programmable file-type detection: a PDF
  exploit recognised by its object layout rather than a `%PDF` header still gets
  opened as a PDF. exav performs the re-type and reports what the rescan finds.
- **`Intermediates:A>B` is anchored at the immediate parent and reads right to
  left.** `B` must be the file's container and `A` that container's container. It
  need not reach the outermost archive (`A>B` matches `…>A>B>here`), but it may
  not float in the middle. exav tracks the ancestry chain through every
  extraction path.
- **`Container:CL_TYPE_ANY` is a wildcard.** clamscan fires such a signature at
  every depth, and exav treats it as unconstrained.

An attribute exav cannot evaluate, including a name the format does not define,
is refused and counted. Ignoring it would let a signature restricted to
`NumberOfSections:3` fire on any section count: a precision loss nobody would
see. The same applies to `Container:` and `Intermediates:` values: every
container type used by the official set is determined (`CL_TYPE_MSCHM`, `_DMG`,
`_NULSFT`, `_AUTOIT`, `_MSEXE`, `_RTF`, `_HTML`, `_XML_WORD`, `_XML_XL` included),
so no signature is refused for its container type. For `CL_TYPE_HTML`,
`_XML_WORD` and `_XML_XL` that meant extracting inline base64 assets from markup
(a brand logo in a phishing page, the lure image in a flat-XML Office dropper),
so the image-hash signatures scoped to those containers can match.

### Database extensions

exav loads most of the file extensions ClamAV recognises in a signature
directory. These it skips:

| Not loaded | What it is | Practical weight |
|---|---|---|
| `.cat` | Microsoft security catalogs | Not in the official database |
| `.ioc` | OpenIOC indicator documents | Not in the official database |
| `.sdb`, `.zmd`, `.rmd` | Legacy signature formats | Not in the official database |
| `.cfg` | DCONF, which switches ClamAV subsystems on or off | Not signature content |
| `.cud`, `.info` | Container and metadata members | Not signature content |

No skipped signature format appears in a stock `daily`/`main`/`bytecode` set,
but a third-party feed shipping `.ioc` or `.cat` would be skipped, unlike in
ClamAV.

### Targets

`Target:` scopes a signature to a file type. Signatures scoped to an unsupported
target do not run, because running a
type-scoped signature on content exav cannot positively type produces false
positives (observed: a Java CVE signature firing on APK members).

| Target | Type | exav |
|---|---|---|
| 0 | Any file | Supported |
| 1 | PE | Supported |
| 2 | OLE2 | Supported |
| 3 | HTML | Supported (HTML, RTF, and a text or GIF that holds an HTML tag ClamAV looks for) |
| 4 | Mail | Supported |
| 5 | Graphics | Supported: an object that reads as an image, or one a `HandlerType:CL_TYPE_GRAPHICS` signature re-typed |
| 6 | ELF | Supported, with `EP` and section offsets (see below) |
| 7 | ASCII text | Supported |
| 8 | *(unused)* | Not implemented; a reserved slot in ClamAV too |
| 9 | Mach-O | Supported, with section offsets; `EP` does not resolve, as in clamscan (see below) |
| 10 | PDF | Supported |
| 11 | Flash / SWF | Supported (`FWS` uncompressed, `CWS`/`ZWS` compressed) |
| 12 | Java class | Supported (gated on the `cafebabe` magic) |
| 13 | Internal engine-generated data | Not implemented |
| 14 | Other | Not implemented |

Under `--clamav-compat`, graphics are what clamscan takes them for: PNG, GIF,
JPEG, TIFF and BMP. Otherwise a WebP, ICO, PNM, QOI, DDS, farbfeld or HDR
image is graphics too, which `sigtool --fuzzy-img` hashes but clamscan does
not while scanning, and so is a JPEG 2000 or JBIG2 image, which neither
reads: it hashes as the same pixels do in a PNG. A build without the
`image-hash` feature keeps to the five. `Target:5` signatures run on graphics, and a `fuzzy_img#` subsignature
is matched against them whatever its target. Where ClamAV has a hash, ours is the
same to the bit, but for a baseline JPEG with a scan for each component, which
ClamAV does not read whole; that one, and an image its decoder refuses, is
hashed as exav shows it
([exav-imagehash](/subprojects/exav-imagehash/#how-exact)). An image is hashed up to
the same size: twice `--max-object-bytes` of pixels, 512 MiB at the default
(about 179 megapixels of RGB). An image past it has no hash in either, and one
that fits that but not the memory a scan is given is `LIMITS-EXCEEDED` in exav.

The entry point and sections are read from the headers of a PE, an ELF or a
Mach-O. On an ELF, `EP` is the entry point's file offset, found through the
loadable segment that maps it (the memory past the segment's bytes included),
and `Sn`, `SL` and `SEn` are the section headers' file ranges, counted from the
null section; on a Mach-O, `Sn`, `SL` and `SEn` count the sections of every
segment in load order. Each was measured against clamscan 1.4.3 with a
signature at the offset and a control three bytes off. `EP` on a Mach-O is not
resolved, by exav or by clamscan (neither `LC_MAIN` nor `LC_UNIXTHREAD`, in
32 and 64 bits). None of the 5,767 ELF and Mach-O signatures in `daily` 28140
(October 2026) uses such an offset.

### Signature-format coverage

Every signature in the official databases and in the `shelter`,
`malware.expert` and `twinclams` third-party feeds loads. Getting there meant
reproducing constructs whose actual behaviour differs from the documentation,
each settled by loading the line into clamscan with a crafted input:

| Construct | What it means |
|---|---|
| Alternation with an empty branch, `(2d4120\|)` | "this run, or nothing". Variable width, so the branch propagates the current position unchanged. |
| Alternation with nibble wildcards, `(5?\|b?)`, `(?4\|?c)`, `(130?\|0?)` | A branch is not a literal. Branches compile to `(value, mask)` pairs; the all-literal case keeps its substring-search fast path. |
| `SEn:` offsets | The match starts inside section n; it need not end there. A pattern beginning in section 0 and running into section 1 matches `SE0:`, and the upper bound is inclusive by one byte. |
| `VI:` offsets | An anchor set, not a window: the match must begin exactly at a `VS_VERSION_INFO` string key. |
| A literal `;` inside a PCRE | Splits the line into extra fields. The format says to write `\x3B`; live signatures do not, and clamscan rejoins them. exav rejoins on unescaped-slash parity, and only across subsignature fields, since signature names contain `/` too. |
| `0:0&(…)` in a logical expression | A `:`-suffix on a subsignature reference, discarded: the reference is the number before the colon. The suffix is not always numeric; two `.lnk` signatures put the header bytes they match there. |
| `(8==9)` and `0=2,&1&2` | `==` for equality and a trailing comma with no second count. Neither is documented; both load. |

PCRE subsignatures run as ClamAV's PCRE2 runs them: 8-bit, without UTF, with
LF newlines, so a pattern character is a byte and case, `\w`, `\d`, `\s` and the
POSIX classes cover ASCII only. exav parses each pattern with PCRE2's grammar and
rewrites it for its two regex engines, each construct settled against clamscan.
An offset hands PCRE the part of the file from it on as the whole subject, and
`r`, `e`, `A` and `g` keep ClamAV's meaning, `g` counting matches for the
expression. A construct with no exact equivalent leaves its signature
unsupported and counted: `\X`, `\G`, subroutine calls and recursion, `(*ACCEPT)`
and the other backtracking verbs but `(*FAIL)`, branch reset `(?|`, callouts,
`(*UTF)`, `(*UCP)` and newline conventions, `\p` other than a general category,
and a condition other than on a group or an assertion. No PCRE subsignature in
the official databases uses one. A pattern that translates but that neither
engine builds is found when `--build-db` writes a database, and counted with the
unsupported signatures there; a scan that reaches one is reported incomplete.

Two more are TDB rather than syntax: `HandlerType:CL_TYPE_GRAPHICS` needs a
graphics type to re-type to, and `Container:CL_TYPE_MHTML` needs MHTML told apart
from mail, which turns on the mail envelope, not the multipart subtype: a
`multipart/related` document with `From:`/`To:` is mail, a `multipart/mixed` one
without them is MHTML.

### Engine options and parser toggles

ClamAV's engine exposes 37 tunables (`cl_engine_set_num`/`_str`) and 13
per-parser on/off bits (`CL_SCAN_PARSE_*`). exav implements the four headline
limits (scan size, file size, recursion depth, file count) and the PCRE file
size limit (`--max-pcre-bytes`), and none of the rest.

| Missing | ClamAV default | Why it matters |
|---|---|---|
| `MAX_SCANTIME` | 120 s | exav has no in-engine wall-clock limit. Its in-core budgets count bytes, members and steps; wall clock is bounded by the kernel-level `--max-scan-secs` (120 s per job under the prefork daemon, opt-in on a one-shot run). As with ClamAV's, the time a client takes to send an `INSTREAM` is not counted. There is none under `--workers threads`, on Windows, or in a library embedding. |
| `PCRE_MATCH_LIMIT` / `PCRE_RECMATCH_LIMIT` | 100000 / 2000 | Backtracking PCRE subsignatures run under a step limit that is counted differently (`--max-regex-steps`, per MiB of the object, 100 million steps for an object under 50 MiB), not in match calls. |
| `CACHE_SIZE` / `DISABLE_CACHE` | 65536 entries | ClamAV caches clean-file hashes; exav does not, which costs time on trees with repeated files. |
| `MAX_EMBEDDEDPE`, `MAX_HTMLNORMALIZE`, `MAX_HTMLNOTAGS`, `MAX_SCRIPTNORMALIZE`, `MAX_ZIPTYPERCG`, `MAX_PARTITIONS`, `MAX_ICONSPE`, `MAX_RECHWP3` | various | Per-subsystem caps exav applies globally or not at all. |
| 13 `CL_SCAN_PARSE_*` toggles | all on | An operator can disable a single parser (`--scan-pe=no`, `--scan-ole2=no`, …); a migrated configuration that does so changes meaning under exav. |
| `FORCETODISK`, `KEEPTMP`, `TMPDIR`, `AC_ONLY`, `AC_MINDEPTH`/`MAXDEPTH`, `BYTECODE_TIMEOUT`/`MODE`/`SECURITY`, `PUA_CATEGORIES`, `DISABLE_PE_CERTS` | n/a | I/O policy, matcher tuning, bytecode policy. |

### Heuristic alerts

Heuristics are emitted by the engine, not the database: across `main` + `daily`
only a handful of signatures are named `Heuristics.*`. ClamAV routes `PUA.`,
`Heuristics.` and `BC.Heuristics.` names down the same potentially-unwanted path.

| exav | ClamAV | Status |
|---|---|---|
| `Heuristics.PDF.ObfuscatedNameObject` | same | exact parity, on by default; exav also reads the objects inside object streams (not under `--clamav-compat`) |
| `Heuristics.Zip.OverlappingFiles` | same | exact parity, on by default |
| `Heuristics.XZ.DicSizeLimit` | same | exact parity, always on (ClamAV has no flag for it either) |
| `Heuristics.Limits.Exceeded.{MaxScanSize,MaxFileSize,MaxFiles,MaxRecursion,MaxScanTime}` | same | parity, via `--partial-as limits-exceeded=found` |
| `Heuristics.GPTPartitionIntersection`, `…APMPartitionIntersection`, `…MBRPartitionnIntersect` | same | parity, via `--detect partition-intersection`; the doubled `n` is upstream's and is kept, since the name is the API |
| `Heuristics.Broken.Executable` | same | parity, via `--detect broken`; an ELF whose section headers were stripped is `Heuristics.ELF.StrippedSectionHeaders` outside `--clamav-compat` |
| `Heuristics.Phishing.Email.SSL-Spoof` | same | parity, via `--detect phishing` |
| `Heuristics.Structured.{CreditCardNumber,SSN}` | same | exact parity |
| `Heuristics.Encrypted.{Zip,RAR,7Zip,PDF,OLE2}` | same | parity |
| `Heuristics.Encrypted.Archive` | ClamAV has `EGG`, no `.Archive` | exav's own name, for other formats |
| `Heuristics.OLE2.ContainsMacros.{VBA,XLM}` | same | exact name parity, via `--detect macros` |
| `Heuristics.Phishing.Email.Cloaked.NumericIP` | same | exact name parity |
| `Heuristics.Phishing.Email.{Cloaked.Username,SpoofedDomain}` | same | name parity; ClamAV runs these on by default, exav does not |
| `Heuristics.Authenticode.HashMismatch`, `…PE.PackedWithInjectionImports`, `…Static.Suspect.<score>`, `…Packed.<packer>` | none | exav only |
| `Heuristics.Broken.Media.{GIF,PNG,TIFF,JPEG}.*` | same | parity, via `--detect broken-media` |

Still missing, and on by default in ClamAV: `Exploit.W32.MS05-002`,
`W32.Parite.B`, `W32.Kriz`, `W32.Magistr.{A,A.dam,B,B.dam}`, `W32.Polipos.A`,
`Trojan.Swizzor.Gen`, `Worm.Mydoom.M.log`, `Phishing.URL.Blocked`,
`Safebrowsing.Suspected-{malware,phishing}`, `BoundsCheck`. Every opt-in ClamAV
alert class has an exav counterpart.

Most of the missing set is detection content for specific 2000s-era malware
families written as engine code. exav will not implement it, for licensing
reasons: a structural heuristic can be rebuilt from the file format it inspects,
but the matching logic for a particular virus family exists only in GPLv2 source,
with no specification behind it, and reproducing it would mean translating that
source, which exav's clean-room rule forbids. It costs detection of a few
long-dead families, and those files are still scanned against the full database.

`BoundsCheck` is raised by ClamAV's own yC unpacker. exav unpacks those files by
running the stub, which recovers the image but does not reproduce that
diagnostic.

`Phishing.URL.Blocked` and the `Safebrowsing.*` names come from a URL-hash
blocklist that is opt-in even in ClamAV (`SafeBrowsing yes`), a different
mechanism from the `.wdb`/`.pdb` lists exav loads. Hosting and refreshing a URL
blocklist is a distribution question more than an engine one, and it is out of
scope for now.

Heuristics are also how ClamAV expresses what exav models as verdicts:
`Heuristics.Limits.Exceeded.*` is `LIMITS-EXCEEDED`, `Heuristics.Encrypted.*`
covers `PASSWORD-PROTECTED`, and `Heuristics.Broken.*` overlaps `UNSCANNABLE`.
ClamAV's form is a `FOUND`; exav's needs the `ERROR` line, which most clients
read as "the scanner broke". `--partial-as password-protected=found` reports
`Heuristics.Encrypted.*` for any encryption, as ClamAV does even when a `.pwdb`
password decrypts the member, while `PASSWORD-PROTECTED` is only what exav
could not decrypt. `--partial-as limits-exceeded=found` turns a limit into
`Heuristics.Limits.Exceeded.<which limit>`, the name coming from a typed limit
kind rather than the reason text. `UNSCANNABLE` has no ClamAV-named equivalent;
under `found` it becomes `Heuristics.Exav.Unscannable`.

### ClamAV's feature surface, for scale

| Surface | ClamAV |
|---|---|
| `CL_TYPE_*` file types | 88 in 1.4.3, 90 in 1.5.3 |
| of those, unpacked into child files | 55 |
| parsed (inspected, no children emitted) | 12 |
| identified only | 23 |
| `Target:` values | 15 |
| TDB attributes | 19 |
| Bytecode host APIs | 107 |
| `clamd` protocol commands | 17 |
| Distinct `Heuristics.*` alert names | 82 |
| DCONF | Signature-controlled feature toggles |

A file-type count is a weak measure of an engine, because most of a type table is
recognition rather than extraction.

### Non-capability differences

* **Updating:** see the Updating row [above](#signature--format-support-whats-missing-whats-added).
* **Quarantine actions, `VirusEvent` and on-access scanning** are
  [out of scope](#out-of-scope-for-now).
* **Volume sets**: ClamAV scans each volume alone. exav joins RAR, ZIP and
  CAB volume sets whose volumes sit next to each other on disk or arrive
  together at the daemon (see
  [split archives](/scanner/guides/daemon/#split-archives)). A volume met
  alone, or as a member of another archive, is scanned on its own and the
  member continued in another volume is reported.

## Out of scope for now

exav prioritises CLI and server use: scanning files and directories, and
answering on a socket. Three ClamAV features are deliberately not implemented:

| Not implemented | What to do instead |
|---|---|
| **Quarantine actions** (`--move`, `--copy`, `--remove`) | Act on the [exit code](/scanner/reference/verdicts/#process-exit-code) or the result line; `--files-from` and `--log` give the same batch plumbing. |
| **`VirusEvent`** (run a command on detection) | Drive it from the daemon's reply or the scan output. |
| **On-access scanning** (`OnAccess*`, fanotify) | Run ClamAV's `clamonacc` against the exav daemon: see [Check files as they are opened](/scanner/guides/on-access/). |

**`clamd.conf` is not read.** exav is configured with CLI flags and environment
variables (see [Configuration](/scanner/reference/configuration/)); there is no
`--config-file`. Migrating means translating the configuration once rather than
editing a file exav would half-honour: ignoring a tuning directive costs
performance, but ignoring `ExcludePath` or `OnAccessPrevention` changes what an
operator believes is running. The [ClamAV flag matrix](/scanner/reference/clamav-flag-matrix/)
lists every `clamd.conf` directive against the exav flag or variable that does
the same job. The intended migration is "change the container, set variables and
flags, read the docs", not a transparent binary swap.

## Licensing & distribution

ClamAV is GPLv2 and its signature database is GPL-licensed. exav is MIT-licensed,
written clean-room from public specifications. It reuses the signature formats
(interoperability, not derivation) but does not bundle or redistribute the GPL
signature database; you fetch it yourself (see [Signatures](/scanner/guides/signatures/)
and [License](/project/license/)). The scanner ships as one binary rather than a
set of system packages and libraries.
