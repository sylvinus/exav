# Forced-materialization inventory & the peak-memory limit

Where `exav-unpack` and `exav-core` hold a whole object (file, archive,
member, decoded sub-container, LZ window, decrypted blob, parsed TOC) in one
contiguous buffer, why each one must, and which limit bounds it.

## Two independent knobs: memory vs. reach

Peak **memory** and scan **reach** are separate, because a streamed member is
never held in RAM.

**1. `--max-object-bytes`: the largest *single* buffer.**
- API: `unpack::Limits::max_buffer_bytes` (core
  `ScanOptions::limits.max_buffer_bytes`), **256 MiB** by default.
  `--max-object-bytes` sets it; it is also what core holds an object whole up to.
- Core's image hash (`fuzzy_img#`) may hold twice it beside the object: the
  decoded pixels with their grey copy where one is made beside them, then the
  grey pixels with the resize. 512 MiB at the default, ClamAV's bound.
- Every forced-materialization site caps its largest allocation here.

  It is **not** a cap on peak memory. Several buffers are alive at once (a
  container, its member and that member's own member are each mid-scan while
  the walk is inside them), so what bounds the total is
  `Limits::max_extracted_bytes` below.

**1b. `Limits::max_extracted_bytes`: what bounds live extraction memory.**
- Default **1 GiB**. `Budget::reserve`/`commit` charge it cumulatively and never
  release, so it is both the total-output bound and the ceiling on how much
  extracted data can be resident at one moment.
- It has to fit inside the address space the process is given. The daemon's
  `fit_limits_to_job_memory` clamps it to half of the per-job memory grant, so
  the in-core limit produces `LIMITS-EXCEEDED` instead of `RLIMIT_AS` killing
  the worker.

**2. `--max-matcher-bytes`: scan reach (CPU/time).**
- API: `Limits::max_scanned_bytes`, default **10 GiB**.
- Bounds the cumulative bytes fed to the matcher for one top-level input
  (members plus re-carved/re-scanned regions). Not a memory cost: a member
  decoded as it is read is bounded by a `BudgetReader`, and `exav-core` holds
  at most `max_buffer_bytes` of it. Raising this knob buys scan time only;
  its job is DoS resistance.

## How an input reaches the extractors

Every entry point runs `exav-core::scan_seekable` (`scan_path` opens the file and
hands it over), and every object, the input and whatever is unpacked from it,
goes through the same pipeline (`scan_object`).

- **Up to `max_buffer_bytes`** the input is read whole and analysed in memory.
- **Past it** the input is read through a `source::BlockCache` (32 MiB held by
  default; blocks of 64 KiB in the library, 1 MiB in the scanner) and gets the
  same scan: every check runs over a
  `source::ByteSource`, reading what it needs of the object. The cache bounds
  memory, not reach: a block evicted is read again. Typing is exact (`detect`
  reads the start, the end, or searches the object).
- **Containers** are walked by `walk` over the same source, at every depth.
- **What cannot run over a source** needs the object in memory and is skipped
  past `max_buffer_bytes`, which makes the result `LIMITS-EXCEEDED` naming the
  size limit unless something is found: the PE structure read from its image (layout,
  icons, section hashes, imphash, Authenticode, the packer check),
  YARA's `pe`/`elf`/`dotnet` modules, the structural heuristics that parse a
  whole file, and every container format read whole (`read_whole`).
- **What reads parts of the object**: the readers of NSIS, AutoIt and UPX take
  from the source what they decode (NSIS its data block as the decoder asks for
  it, AutoIt a record at a time, UPX a block of its chain or the run its
  `PackHeader` describes), and the PE packers' reader holds the image, which the
  emulator maps. What they hold must fit `max_buffer_bytes`, whatever the
  object's size; what does not is `LIMITS-EXCEEDED`. An ELF or a Mach-O is typed
  from its start. A solid NSIS stream longer than a member is handed over as a
  stream, decoded as it is read. The archive after a packed image is streamed
  from where it lies, as a self-extractor's is.
- **What a scan makes** of an object that large, its normalised text views,
  goes to spill files when the host provides them (`ScanOptions::spill`; the
  `exav` binary passes its `--spill-dir` ones). Without them those views are
  skipped and the result is `LIMITS-EXCEEDED`.

## The walk

`walk` is the one way in. Each member reaches the visitor as a `Member`:
`Bytes` for one decoded whole, `Stream` for one decoded as it is read.

- **Single-stream compressors** (gzip, bzip2, xz, zstd, lzip, lzw, lz4): a
  `Read` decoder straight off the source, no buffering on either side.
- **Stored-offset containers** parse a small header or table through
  `Read + Seek`, then seek and `take` each member (`stream_stored`): ar, cpio,
  partition (a volume over `max_buffer_bytes` that holds a filesystem exav
  reads is walked in place instead), machofat, tnef, onenote, sfx, pyc, and the ISO 9660 trees
  of iso.
  A part of a table left unwalked (too many partitions or ISO directories, a
  truncated table) is a member of its own, reported unsupported.
- **ISO** walks its ISO 9660 trees and then its UDF tree, skipping files the
  first already emitted. The UDF walk streams each file from the runs of the
  image it occupies.
- **SFX** finds the appended archive as far into the file as detection looks, a
  window at a time, and streams `[offset, EOF)` as one member.
- **swf**: CWS/ZWS bodies decode through a zlib/LZMA `Read` behind the rebuilt
  FWS header. **szdd**: SZDD's LZSS as a streaming `Read`; KWAJ is decoded whole.
- **Solid blocks (7z, cab)**: the block or folder is a forward-only `Read`;
  each file is a `take(size)` window after skipping to its offset, so the
  decompressed solid unit is never buffered. 7z reads its header from the end
  of the source and a folder's packed bytes from where they are
  (`source::Reader`), so the archive is not held; the members before the one
  wanted are skipped and charged to the scan budget before they are decoded.
  AES folders take the buffered CRC/password path and BCJ2 folders the graph
  decoder, each holding the folder's packed bytes (at most `max_buffer_bytes`).
- **WIM** (`formats/wim`): the header, the table of resources and the directory
  tree (held, up to `max_buffer_bytes`) are read from where they are; a file
  resource is a `ResourceReader` that reads and decodes a chunk at a time. With
  checksums verified its SHA-1 is checked as it is read, and a mismatch is an
  error at its end. **xar**: the table of contents is inflated (up to 64 MiB)
  and each member is a reader over its range of the heap.
- **DMG**: the UDIF disk is a `Read + Seek` over its decoded runs, and its
  HFS+/APFS files are read from it (`formats/hfsplus.rs`, `formats/apfs.rs`).
  The directory records of a volume are kept, up to `max_members`, to build
  paths; a file within `max_buffer_bytes` is held while it is read, a longer
  one is streamed.
- **Virtual disks (VHD, VHDX, QCOW2, VMDK)**: a `VDisk` (`formats/vdisk.rs`),
  a `Read + Seek` that reads the container's tables from the source as units
  are reached and holds nothing but a cache of decoded compressed units (32
  MiB at most) and, for a streamOptimized VMDK, an index of one entry per grain
  (counted against `max_buffer_bytes`). A disk of at most `max_buffer_bytes` is
  read into one member; a larger one is walked in place (`formats/volumes.rs`):
  its filesystems (NTFS, FAT, exFAT, ext, HFS+, APFS, SquashFS, cramfs, romfs,
  EROFS) are read through the disk as a `Read + Seek`, one file at a time, a
  file within `reserve()` held and a longer one streamed (`vol::Got::Stream`).
  What the disk decodes is charged to the scan budget. A
  raw image of one of them, and a raw partitioned disk with a volume over the
  limit, are walked the same way.
- **The filesystems** (`formats/{ntfs,fat,exfat,ext,hfsplus,apfs,squashfs,
  cramfs,romfs,erofs}.rs`, on `formats/vol.rs`) hold a few blocks of metadata
  and one file of at most `reserve()` bytes, whatever the volume; a longer file
  is a `Read` over its stretches (`vol::Pieces` over a `vol::Plan`, or a
  `vol::Fill` of their own for the compressed ones), which fails where the
  volume stops giving it. Directories are read a block at a time;
  the total read of directories is bounded by the volume's size (a directory
  that lists one above it, or shares blocks with another, is walked once or
  runs the bound out and is reported).
- **NSIS, AutoIt, UPX and the PE packers** decode each member whole from the
  parts of the object they read (`hold`, `hold_prefix` and `read_image`:
  zero-copy when the source is in memory, else at most `max_buffer_bytes` at a
  time), and their members come out as `Bytes`, except the archive after a
  packed image and an NSIS solid stream longer than a member, which are streams.
- **Everything else** is read whole (`read_whole`: zero-copy when the source is
  in memory, bounded by `max_buffer_bytes`), and its members come out as
  `Bytes`.

Every member is charged to the scan budget; a streamed one is also held to the
compression-ratio guard once it is past `max_buffer_bytes`, and one over it is
left out (what was decoded of it is charged) while the walk goes on to the next.
A read that failed on the source ends the walk as an error, never as the end of
the container.

**Members, in exav-core.** One that fits in `max_buffer_bytes` is held and
fully analysed. A larger one is written to a spill file and scanned from there
like any object too large to hold, up to a decode error if it has one. With
no spill, or when the spill has no room for it, the rest of the member is
counted (its first decoding), the reading that did is stopped and its decoder
let go, and the container is read a second time: the members before it are left
to the reader, the scan of the member runs in that reading, and the members
after it go on in it. A read that goes back decodes the member again from its
start, and a pass over a range (`ByteSource::chunks`, `ByteSource::find`,
`source::windows`) does so once for all of it (`tree::redecode`). A consumer
that reads a range a window at a time still goes back for each read-ahead.
What goes back counts toward `--max-matcher-bytes`, and so does what the second
reading's decoder skips, past which the scan is reported `LIMITS-EXCEEDED`
unless something is found; what that decoder gives in order does not. Each
reading of the container made to decode a member again charges the same meter
(`Budget::fresh` shares it) for what its reader decodes to reach the member:
a reader that decodes what it does not hand over (7z, RAR, Inno, CHM, a CAB
folder: its gaps and what a visitor left of a file, the NSIS attempts that are
not taken, the rest of an email part) charges it to the budget it is given as
it decodes it (`stream::skip_decoded`), and so does a directory a reader
decodes to read and hands to no one (the 7z encoded header, the XAR table of
contents, a compressed WIM metadata resource: `stream::Charging`). Memory is
the block cache, three blocks of the member's end, a
read-ahead of a quarter of the cache, and two decoders of the member (the second
reading's, and the one a read that goes back makes). Only a member whose
container cannot be read a second time has its first `max_buffer_bytes` bytes
scanned and the scan reported `LIMITS-EXCEEDED` unless they hold a detection.

**Panic containment**: `walk` runs its dispatch inside `catch_unwind`, so a
decoder panic becomes `Unscannable`.

## Why some buffering is unavoidable

A site must hold a whole object when:
- a decoder or parser needs **random access** over the decoded bytes (a
  ZIP/7z central directory or TOC, a PDF xref);
- **decryption** needs the full ciphertext (ZipCrypto, WinZip-AES, an encrypted
  7z header);
- an **LZ sliding window** is inherent to the codec (RAR3/RAR5, LZX);
- a third-party crate's API takes `&[u8]` or returns `Vec<u8>`.

There the rule is to bound the buffer at `max_buffer_bytes`, not to eliminate
it.

---

## Enforcement status

### Bounded by the knob (`max_buffer_bytes`)

- **exav-core buffers**: the whole input and a member are each held up to
  `max_buffer_bytes`; one larger is read through a block cache (the input, a
  spilled member). A check that needs a larger object whole reads it only up
  to the same limit.
- **Streaming member API**: `BudgetReader` caps each member and errors (never
  truncates) past it.
- **Per-format member buffers**: every `Entry.data` and decoded blob goes
  through `bounded_read` / `bounded_read_salvage` or an explicit `len > cap`
  check, with `cap = budget.reserve() = min(max_extracted_bytes − used,
  max_buffer_bytes)`. The UDF walk checks a file's size before copying it out,
  so unwritten extents (zeroes) cost nothing until then.
- **Decoders that thread `max_buffer`**: CAB (`Cabinet::new`, each folder and the
  combined buffer), 7z solid blocks, PPMd input and output, BCJ filters, DMG
  HFS+/APFS files (a size past `reserve()` is a limit; a compressed one is
  unpacked under the same cap), an encrypted
  DMG (decrypted whole), encrypted ZIP members
  (`read_encrypted_member`), ARJ (the whole archive on entry), VBA
  (`decompress`, `build_artifacts`), the `ar` name table, the RAR3 window
  (rejected past the limit), ISO and UDF directory reads.
- **PDF object streams read to follow a reference**: each is decoded once, to
  at most `max_buffer_bytes` and within what `max_extracted_bytes` has left in
  all, kept for the rest of the document and charged to `max_extracted_bytes`
  as bytes parsed again. One that does not fit ends the scan with a limit.
- **PDF active content** (`pdf-javascript`, `pdf-uris`): each string is charged
  to `max_extracted_bytes` as it is taken, and a member stays within
  `max_buffer_bytes`. A string that does not fit ends the scan with a limit.
  Following a reference ends the scan with a limit once the bytes parsed since
  the object began, object streams read for it included, reach the room of one
  member.
- **Bounded by the default limit, not the knob**: the 7z encoded header (a
  header carries no `Budget`) and the DMG decrypt block size.

### Input-bounded

These copy a slice of their input, which the caller already capped at
`max_buffer_bytes`, so they cannot exceed it:
- PDF stream bodies and filter working copies (the decoded output is bounded
  like any member);
- the RAR3/RAR5 compressed-member copy and its padding.

### Fixed literals, at or below the knob's default

Routing these through the knob would only let an operator lower them:
- `rar5_unpack.rs` `MAX_WINDOW_SIZE` (64 MiB, in the one-call `unpack50`
  only: the walk bounds a RAR5 window by the buffer limit), the `xar.rs` TOC (64 MiB),
  `udif.rs` runs and xz dictionary (64 MiB), the decoded runs `DmgReader`
  keeps (32 MiB), the LZ4 streaming reader's block (8 MiB decoded, 16 MiB
  read);
- `PREALLOC_CAP` (16 MiB): a pre-allocation clamp only, growth is capped
  elsewhere;
- core's JavaScript normaliser output (32 MiB). The raw bytes are scanned in
  full; when the normalised view is cut, the scan is reported incomplete
  (`LIMITS-EXCEEDED` unless something is found). The normaliser reads the
  script in one pass and holds only the output (a renamed identifier is a mark
  and an id in it until the end), one entry for each identifier and the calls
  still open (at most 256). The cap counts the output bytes only; the buffer
  that holds the marks has a bound of its own at twice the cap (64 MiB), past
  which the view is cut and reported the same way. In the decoding mode a
  `fromCharCode` list is held as numbers, at most 8 Mi of them (32 MiB).

### Excluded by design

- The **trusted signature database** (`exav-core` `database.rs`, `cvd.rs`): not
  scan input; hashed and deserialized whole, bounded by `CvdLimits` when
  unpacked.
- Fixed small protocol and detection buffers: the 64 KiB HTTP range block
  (`source.rs`), the typing heads.
- Format constants: the deflate 32 KiB and Deflate64 64 KiB dictionaries, the
  4096-entry LZW table, 255-byte names.
