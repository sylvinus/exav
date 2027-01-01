---
title: Supported formats
description: The archive, container, document, and executable-packer formats exav-unpack opens, their codecs and encryption schemes, and what is detected but not yet decoded.
---

exav-unpack opens archives, disk images, structured documents and packed
executables, recursively, in pure Rust and under the decompression-bomb
budget. Content it recognises but cannot fully decode comes back as a member
with `unsupported` set and the reason, through the
[crate](/unpack/rust/), the [command](/unpack/cli/) and
[`@exav/unpack-wasm`](/unpack/wasm/) alike. What the scanner does with each
format, and how it reports such content, is on the scanner's
[Supported formats](/scanner/reference/formats/) page.

Each format is a Cargo feature; see [the crate's features](/unpack/rust/#features)
to build a subset. The [file formats](/formats/) page puts what the
scanner, the extractor and the viewer do with each format side by side.

## Archives

| Format | Notes |
|---|---|
| ZIP | Every common method (see [codecs](#codec-level-coverage)) and [decryption](#encryption-support); orphan local headers and deferred-size members are carved too |
| gzip · bzip2 · xz · zstd · lzip · `.lzma` · `.Z` (LZW) · LZ4 · CryptFF | Streaming decompressors: a member is decoded as it is read, at any size. Concatenated streams and frames are followed for all of them. An xz stream with a check the decoder does not read (SHA-256, the reserved types) is decoded without it, as liblzma does; a `.lzma` file is known by its extension and a plausible header; CryptFF has no codec: its content is the bytes after a 16-byte header, each flipped |
| RPM | The package's install scripts, one member each, and its payload (usually a compressed cpio) |
| ARC (SEA ARC / PKARC / PAK) | the pre-ZIP archiver; a member failing its CRC-16 after a full decode is still returned, as in ZIP |
| tar | POSIX/GNU |
| 7z | Every common coder (see [codecs](#codec-level-coverage)) and AES-256 [decryption](#encryption-support) |
| CAB · CHM | Microsoft cabinet / help (ITSF + LZX) |
| RAR | RAR3 and RAR5, including solid archives; a member is its whole stream, whatever size its header declares, and one failing its CRC after a full decode is still returned, as in ZIP (see [codecs](#codec-level-coverage)) |
| ARJ · LHA | classic archivers |
| ALZ · EGG | ESTsoft's Korean archivers: ALZ stored, deflate and bzip2 members; EGG stored, deflate, bzip2, LZMA and AZO members (a block failing its CRC after a full decode is still returned, as in ZIP) |
| InstallShield `.z` | the older installer archive (PKWARE DCL implode) |
| ISO · UDF | CD/DVD/Blu-ray images: the ISO 9660 tree (with Joliet) and the UDF tree, including UDF-only images with no ISO 9660 descriptor. A bridge image carrying both is walked once per file (a file is its first sector and its length) |
| `ar` (.deb / .a) · cpio (RPM) · xar (.pkg) | Unix and package archives. A cpio is read to the end of the file, every archive of an initramfs in turn, and bytes that are not a header are scanned as they lie. A xar member stored, or in the zlib, bzip2 or LZMA style, is decoded as it is read; a member in another style is scanned as stored and reported |
| DMG | Apple UDIF, including [encrypted](#encryption-support), with HFS+/APFS extraction; recognised by its trailer when its data opens with a bzip2 or xz run |
| FAT12/16/32 | files inside a disk image, with their paths, reassembled from the cluster chain, so a fragmented file comes back whole |
| exFAT | files inside a disk image or a memory card's, with their paths, reassembled from the cluster chain (or the run a file with no chain is in). What is past a file's valid length reads as zeros |
| ext2/3/4 | files inside a Linux disk image, with their paths, reassembled from the inode's extent tree or block map (inline data, meta block groups and bigalloc included; a preallocated extent reads as zeros). A file in an encrypted directory is reported. Symlinks and device nodes hold no bytes and are skipped. The journal is not replayed |
| SquashFS | firmware, live and snap images: gzip, LZMA, LZO, XZ, LZ4 and Zstandard blocks, fragments and sparse blocks, both byte orders; version 4 |
| cramfs · romfs | the small read-only filesystems of boot images; cramfs in both byte orders, with room for boot code and with holes; romfs with its hard links read as the files they name |
| EROFS | files stored plain, with their tail after the inode, in chunks with holes, or compressed (LZ4, LZMA, DEFLATE, Zstandard; the full and the compact index), read an extent at a time; a file whose tail is in the packed inode (fragments) is reported |
| ZOO | Rahul Dhesi's 1986 archiver, both codecs (LZD, a 13-bit LZW, and LZH). A member failing its CRC-16 is still returned, as in ZIP. Deleted members are extracted too: ZOO flags them and leaves the bytes in place |
| NTFS | files inside a disk image, walked through the MFT: reassembled from their data runs (including across `$ATTRIBUTE_LIST`), read in place when resident, LZNT1-decompressed when compressed. A file's alternate data streams are members too. Data runs short of the declared size are reported. The MFT walk also surfaces deleted-but-resident records a directory walk cannot see |
| WIM (`.wim`/`.esd`) | Windows imaging format: file resources with their paths, uncompressed, XPRESS or LZX. When checksums are verified (the `checksums` feature), a resource failing its SHA-1 delivers its bytes and then ends its stream with an error; LZMS resources are reported |
| `asar` | Electron's archive, its files stored as they are. A file kept beside the archive (`unpacked`) is listed by name and not extracted; a file the archive should hold and does not is reported |
| VHD · VHDX · QCOW2 · VMDK · VDI · Android sparse | virtual disks, reconstructed to the guest disk, then opened in turn: VHD fixed and dynamic, VHDX through its block allocation table, QCOW2 including deflate-compressed clusters, VMDK sparse and streamOptimized (the shape inside an OVA), VirtualBox's VDI, and the sparse images Android is flashed with. Delta images against a parent (differencing VHD, VHDX and VDI, QCOW2 with a backing file) are reported, not skipped |

ALZ and EGG matter for Korean-language targets, where ALZip is common, and so
does HWP3 (under [Documents](#documents--email)), the Korean government's
standard document format and a recurring spear-phishing carrier:

- **ALZ** is cross-checked field by field against `unalz` (zlib-licensed) and
  `unar`.
- **EGG** is written from ESTsoft's published *EGG Format Specification v1.0*;
  every block's CRC-32 validates the decoder. AZO, ESTsoft's own codec, is not in
  the specification: exav's decoder is a port of `EggDotNet` (MIT, credited in
  `NOTICE`), the one permissively licensed implementation.
- **HWP3** preamble offsets come from `java-hwp` (Apache-2.0, credited in
  `NOTICE`), validated against a document Hangul Word Processor wrote.

## Size: what is read as it goes, and what is read whole

The bound on what is held in memory at once is `Limits::max_buffer_bytes`
(256 MiB by default; `--max-object-bytes` on the command, 1 GiB).

These are decoded as they are read, at any size, and their members come out as
a `Member::Stream`: ZIP, tar, CAB, ISO/UDF, LHA, `ar`, cpio, 7z, WIM, xar,
RAR (volume sets too), CHM, OLE compound files (MSI included), email and
mailboxes, TNEF, OneNote, SWF, SZDD, CryptFF, partition maps, self-extracting
executables, universal Mach-O, `.pyc`, and the single-stream compressors above.
The exception: an encrypted ZIP member is decrypted and decoded whole under
that bound. A ZIP's Shrink, Reduce and Implode members are decoded as they are
read, and so is a 7z folder with an encrypted coder, which is decrypted as it
is read, its password found by decoding its
first member to the CRC in the header. A CHM is read a chunk of its directory
and a frame of its LZX stream at a time. A compound file
is read stream by stream from its sectors; the streams the macro and
embedded-object passes need are held under the bound, and an encrypted Office
package past it is decrypted as it is read. A mailbox is split message by
message, whatever its size, at the `From ` lines that a message follows (what
comes after the line is typed as the scanner types a message; any other `From `
line belongs to the message before it), and a message past the bound is read
part by part. A RAR is read from where it lies,
its members decoded as they are read in the archive's own dictionary, which
is held and must fit the bound (a member whose dictionary does not is
reported); a RAR with encrypted headers, encrypted members or RAR5 links is
read the same way, decrypted as it is read and a link decoded again from the
member it names, and a stale member of a solid group (one after a
member that failed) is held under it until its CRC says the bytes are its own. A 7z reads its header and a WIM its
directory tree whole under it too; the rest of each is read from where it lies
in the source, so the archive is never held.

Disk images are walked at any size, and a file in one comes out as a stream,
read from where the volume has it, when it is past the bound; a file within it
is held. That covers a DMG (an encrypted one is decrypted whole under the same
bound), the virtual disks VHD, VHDX, QCOW2, VMDK, VDI and Android sparse images, which are read as a
seekable disk (a unit is fetched when a read reaches it, and decoded units are
cached up to `--object-cache-bytes`, 32 MiB), and the partition maps and filesystems on them or on
their own: FAT, exFAT, NTFS, ext, SquashFS, cramfs, romfs, EROFS, HFS+ and APFS,
read in place. A file stored compressed is read a unit at a time: a
compression unit of NTFS (LZNT1), a block of HFS+ and APFS (decmpfs, in the
resource fork), an extent of EROFS; a decmpfs file kept in its attribute is one
unit, held under the bound and reported past it, and an EROFS file whose tail
is in the packed inode is reported. A
stream that fails where the volume stops giving the file ends with an error
after the bytes there were. A hole of a sparse file reads as zeros, counted
against `Limits::max_hole_bytes` rather than the scan budget, and a file can
declare a length far past what the volume backs: what a stream gives is bounded
by the scan budget (`Limits::max_scanned_bytes`). Every APFS volume of a container is walked. A file macOS
compressed (decmpfs) keeps its bytes in an attribute or its resource fork
instead, and is unpacked (zlib, LZVN, LZFSE). Any other resource fork is
reported, not read, and the data fork is read beside it. An encrypted APFS
volume is reported.

NSIS, AutoIt, UPX and the runtime packers of a PE read the parts of the file
they decode and hold only what they must under the bound: an installer's
blocks are decoded as streams (an LZMA dictionary is held), a script is read
one record at a time, UPX one block of its chain (or the run its pack header
describes), a packer's stub the image of the PE, which the emulator maps. The
file can be any size; a part past the bound is a `LimitHit`. An ELF
or a Mach-O is checked for UPX from its start. The archive after a packed
program's image is read from where it lies, as a self-extractor's is.

Every other format is read whole: a container larger than the bound is a
`LimitHit` and its members are not reached. That includes PDF and ARJ, so
raise the bound where such files are expected. A member past the bound that
such a format decodes whole is left out, and the walk goes on to the next. The
scanner's own bounds for the same formats are on its
[Supported formats](/scanner/reference/formats/#size-what-is-read-as-it-goes-and-what-is-read-whole)
page.

## The complete gap list

Every container or codec exav-unpack does not decode. If something is not
here, it opens it.

### Recognised and reported

exav-unpack opens these far enough to know what they are, then reports them
unsupported (encrypted, for the last): the caller learns the members went
unexamined, rather than getting the compressed bytes as if they were content.

| Format / codec | Why it is open |
|---|---|
| ACE | No encoder exists to validate a decoder against, and the one sample obtainable is rejected as invalid by both `lsar` and `unace` |
| StuffIt / StuffIt X | Compression methods undocumented; the only implementations are closed-source or GPL |
| Inno Setup before 5.1.5 and from 7.1.1 | The layout changes across setup-data versions; `innoextract` (zlib license) is the reference. 5.1.5 to 7.1.0 are decoded, files named by their place in the installer; an encrypted file, or encrypted setup data (6.5's `Encryption=full`), is reported encrypted, one in a separate `setup-1.bin` reported |
| UPX-packed DOS executables | Told by their PackHeader and its checksum. UPX's 16-bit decompression forms and the rebuild of the EXE header with its relocations are not written; the packed bytes are scanned |
| ZIP method 10 (DCL Implode) | No tool in print creates one, so a decoder could only be validated against found samples |
| ZIP methods 94 / 96 / 97 (MP3, JPEG, WavPack) | WinZip-only; no other extractor in the reference set reads them |
| WIM LZMS resources | Used by `.esd` images and `wimlib --solid` |
| RAR dictionaries larger than `Limits::max_buffer_bytes` | The window is held, so it must fit the bound; such a member is reported with that reason |
| RAR 1.5 / 2.x compression (unpack versions 15, 20, 26) | No permissively licensed decoder to port or check against; stored members of these archives are extracted |
| KWAJ LZSS, MSZIP and LZH methods | Stored and XOR-obfuscated KWAJ members are decoded |
| 7z BCJ ARMT / PPC / SPARC / IA64 / RISC-V | Minor architectures |
| 7z Deflate64 / Zstandard coders | The Zstandard coder is a 7-Zip ZS fork extension |
| PKWARE Strong Encryption | Rare, proprietary; reported encrypted |
| Outlook data files (PST, OST), ZPAQ, UHARC, FreeArc, lzop, Apple Archive, Expert Witness (E01) images, LVM2 volumes, XFS and btrfs, signed or compressed binary PGP messages, the files that PyInstaller and .NET single-file programs carry | Recognised, no reader written |

They are listed because [an attacker picks a format by what the victim can open](/unpack/how-it-works/#the-parity-principle),
so they are gaps against the tools that open them. For ACE and StuffIt
the blocker is [validation](/unpack/how-it-works/#validating-a-decoder):
with no trustworthy implementation to check against, a subtly wrong decoder emits
plausible bytes rather than errors.

### Where recognition itself is the question

A format with no detection is the weaker failure: the file is passed on as
whatever it looks like and its members are never reached. Recognition is much
cheaper than decoding and removes that hole on its own:

| Format | exav-unpack | Sniff |
|---|---|---|
| InstallShield InstallScript cabinet | **Decoded** (a cabinet holding its header; files in the other cabinets of a set are reported) | `ISc(` at 0 |
| InstallShield `.z` archive | **Decoded** | `13 5D 65 8C` at 0, confirmed against the header's own arithmetic (declared archive size, table-of-contents offset) |
| ext2/3/4 | **Decoded** | `0xEF53` at offset 1080; nothing at offset 0 identifies the image |
| exFAT | **Decoded** | `EXFAT   ` at 3, zeros to 64 and `55 AA` at 510 |
| SquashFS | **Decoded** | `hsqs` (or `sqsh`, big-endian) at 0, and the 96 bytes of the superblock |
| cramfs | **Decoded** | the magic in either byte order and `Compressed ROMFS` at 16, at 0 or 512 |
| romfs | **Decoded** | `-rom1fs-` at 0 |
| EROFS | **Decoded** | `E2 E1 F5 E0` at 1024 |
| ZOO | **Decoded** | tag `0xFDC4A7DC` at 20 plus a non-zero version byte at 32; the leading `ZOO ?.?? Archive.` text may be anything |
| AppleSingle / AppleDouble | **Decoded** (the data and resource forks) | `0x00051600` / `0x00051607` |
| JPEG | **Opened** (the pictures it stores: the Exif thumbnail, the pictures of a multi-picture file, any other stream in its segments or after its end) | `FF D8 FF` at 0, tried after every other format |
| TIFF, and the camera RAW files built on it (DNG, CR2, NEF, ARW, ORF, RW2, PEF...) | **Opened** (each directory after the first of a plain TIFF, as a TIFF file of its own; every preview of a RAW file) | `II*\0` or `MM\0*` at 0, the Olympus and Panasonic variants |
| Camera RAW that is not a TIFF (CR3, CRW, RAF, X3F, MRW) | **Opened** (every JPEG preview) | the signature at 0 |
| lrzip | Recognised, reported | `LRZI` at 0 |

ext is walked as a filesystem rather than carved, for the same reason as FAT: a
file written into a hole lands in several extents. InstallShield `.z` is read
through the MIT `unshield` crate; the header check keeps four magic bytes alone
from reporting ordinary files as archives exav then could not open.
InstallScript cabinets are read as the MIT `unshield` C library reads them. A
set is a header (`data1.hdr`, or the start of `data1.cab`) and its data
cabinets: a cabinet that holds its header is opened, and a file the header
places in another cabinet of the set, or a data cabinet whose header is a file
of its own, is reported. AppleDouble's `._name` files, which macOS puts in
`__MACOSX/` in a ZIP, are opened like any other: most hold no fork, only
Finder information, and pass with nothing to report.

A JPEG, a TIFF and a camera RAW file are listed as containers so that the
pictures they store beside the one they are can be scanned: a signature, an
image hash or a QR code reaches a preview or a thumbnail as it reaches a file.
Nothing is decoded: a member that is a JPEG stream is the range of the file
that holds it, and a directory of a TIFF file is written as the small TIFF file
it would be, with the strips it lists read from where they are. A JPEG or TIFF
with no picture besides its own has no member. A camera file's sensor data is
not a picture and is not listed. The readers are public as `exav_unpack::raw`.

lrzip stays at recognition for a licensing reason. It has no published
specification: its long-range match stream is defined only by its GPL source,
which exav's clean-room rule forbids reading, and inferring an exact bitstream
from black-box behaviour is not something to claim. Reporting the format tells the caller there is a gap,
where a guessed decoder would produce plausible bytes and no sign of one.

Still unrecognised, each for a stated reason:

| Format | Why not |
|---|---|
| Compact Pro, DiskDoubler | No authoritative magic: `file`'s database does not carry them, and a guessed signature would report ordinary files as archives it cannot open |
| MacBinary | No magic at all, only a heuristic over header fields (a zero at 0, a length byte at 1, a CRC at 124), with a false-positive rate on arbitrary binaries |
| Wise installer | A PE carrying a marker string; the outer PE is passed on as it is |
| Brotli as a bare stream | A raw Brotli stream has no magic number; `.br` is identified by a `Content-Encoding` header a file on its own does not carry |

### Codec-level coverage

**ZIP**, reachable by every extractor in the reference set and both OS shells:

| Method | Name | exav |
|---|---|---|
| 0 | Store | yes |
| 1 | Shrink | yes |
| 2–5 | Reduce | yes |
| 6 | Implode | yes |
| 8 | Deflate | yes |
| 9 | Deflate64 | yes |
| 10 | PKWARE DCL Implode | **no** |
| 12 | bzip2 | yes |
| 14 | LZMA | yes |
| 93 | Zstandard | yes |
| 94 | MP3 | **no** |
| 95 | XZ | yes |
| 96 | JPEG | **no** |
| 97 | WavPack | **no** |
| 98 | PPMd | yes |

ZIP64, orphan local headers (dual indexing) and deferred-size members are
handled. Encryption is under [Encryption support](#encryption-support).

**7z:** Copy, LZMA, LZMA2, PPMd, BZip2, Deflate, AES-256 (including encrypted
headers), Delta, BCJ x86/ARM/ARM64 and BCJ2. BCJ2 is the only 7z coder with
several input streams, so the folder's bind-pair graph is resolved rather than
walked as a chain. Missing: the minor-architecture BCJ filters, and the Deflate64
and Zstandard coders.

**RAR:** RAR3 (LZ + PPMd) and RAR5 (LZ), including solid archives (the window,
Huffman tables and PPMd model carry across the group, and a member decoded
after one of the group that could not be is reported when its CRC disagrees),
the
standard filters RAR writes, encrypted members and headers,
and hard links and
file copies. Checked against official RAR 6.12 and 7.23 output across methods,
solid groups, filters, dictionary sizes, volumes, recovery records and
encryption. A member split across volumes is reported, since the rest of its
data is in a sibling file; the bytes of a split stored member that are present
are still returned. The command joins a volume set it is given
([`--volume`](/unpack/cli/#what-it-adds)).

**CAB / CHM:** MSZIP, LZX and Quantum; CHM is ITSF + LZX, with multi-frame LZX
intervals missing.

**Disk images:** ISO 9660 + Joliet, UDF, DMG (HFS+/APFS, LZFSE/LZVN, encrypted),
VHD, VHDX, QCOW2, VMDK, VDI, Android sparse, FAT12/16/32, exFAT, NTFS,
ext2/3/4, SquashFS, cramfs,
romfs and EROFS. Images whose payload
lives in a parent file (differencing VHD, VHDX and VDI, QCOW2 with a backing file) are
reported rather than partially reconstructed.

### CAB Quantum

Quantum is an arithmetic coder over adaptive frequency models, shipped with
Office-97-era cabinets, and still reachable: 7-Zip decompresses Quantum cabinets
today. Microsoft published the cabinet container but never the Quantum
compressor, so exav's decoder was written from a functional specification and
validated against `cabextract`/libmspack as an oracle, never a source: byte-exact
on the reference cabinet, and on 107 generated streams across every window size
(10 to 21) with outputs up to 11 KB, with no disagreement. exav also rejects
matches that overshoot a frame or reach behind the start of a folder, which an
encoder cannot produce, so a corrupt stream does not turn into plausible output.

## PE packers

| State | Packers |
|---|---|
| **Unpacked, per format** | UPX, all methods: NRV2B/2D/2E (UCL), LZMA and DEFLATE, including the bare-`PackHeader` layout, decoded to the size the header records (a run matching its Adler-32 first), then rebuilt as a PE (a stripped or patched `PackHeader` falls back to running the stub) |
| **Unpacked by running the stub** | ASPack, Petite, FSG, NsPack, MEW, Upack, WWPack, PESpin, Yoda's Cryptor, and anything else that looks packed, under a bounded x86 interpreter that captures the image the stub rebuilds (the `pe-emu` feature). Measured coverage is on the [PE stub emulation](/scanner/concepts/pe-emulation/#measured-coverage) page |
| **Reported unsupported** | A file whose packer exav identified but could not unpack, and a DOS executable packed by UPX (told by its PackHeader and its checksum), which is not unpacked. A file sent to the emulator only because of its shape yields nothing if nothing comes out |
| **Reported, never unpacked** | VMProtect, Themida/WinLicense, Enigma: virtualizers; the functions they virtualize cannot be recovered, and the rest of the image is not unpacked |

A per-packer decoder has to be written against a format the packer's author is
free to change; what no packer can avoid is that its stub rebuilds the original
image in memory and jumps to it. exav runs the stub in a sandbox with no syscalls
and no host memory, and takes the image at that jump. Nothing is emitted unless
it reads back as a valid PE. See [PE stub emulation](/scanner/concepts/pe-emulation/).

## Documents & email

| Format | What's extracted |
|---|---|
| OLE2 (legacy Office, MSI) | streams, VBA-macro decompression, Excel 4.0 (XLM) macros |
| OOXML | the modern Office ZIP container |
| PDF | object streams (FlateDecode, LZW, ASCII85, ASCIIHex, RunLength, Brotli and filter chains), JavaScript, URI and launch-action harvesting; [decryption](#encryption-support) |
| HWP3 (Hangul Word Processor 3) | the deflate-compressed body |
| RTF | embedded hex objects |
| MIME email | decoded attachments and parts, named `email-part-N` (in a mailbox, `mbox-K/email-part-N` for message K, counted from 0), and those of attached messages, as deep as the nesting setting (`--max-unpack-depth`; so are the multiparts nested in a message, and past it the scan stops at a limit); past the buffer limit the same, read part by part. A message has no magic bytes: a file is one when it is typed as one by the [scanner](/scanner/reference/formats/) (`From `, `Received: ` or another mail header first, or a header block with a MIME header), and a script with a `From:` line is not. The headers of a message are not a member: `exav-grep` searches them as `file!headers` |
| S/MIME and CMS envelopes (`.p7m`, `.p7z`) | the content a signed or compressed envelope holds, in binary or base64; the signature is not checked, and an encrypted envelope is reported |
| TNEF (`winmail.dat`) · OneNote · Adobe XDP | embedded-file carriers |

## Executables

Packed executables are under [PE packers](#pe-packers). A Mach-O universal
("fat") binary is split per architecture.

## Other carriers

Formats that are not archives but still carry a payload:

| Carrier | What exav extracts |
|---|---|
| NSIS, SFX installers, AppImage | the packaged files |
| AutoIt (EA05, EA06) | the script, a compiled one as text in the form ClamAV writes it, and the files it installs |
| MS-SZDD / KWAJ | the original file from SZDD, and from KWAJ stored or XOR members (other KWAJ methods are reported) |
| BinHex, uuencode | the decoded binary |
| LNK | embedded command-line strings and target paths |
| Python `.pyc` | bytecode strings and constants |
| GPT / APM / MBR partition maps | the partitions, then each filesystem inside |
| Java `.class` | constant-pool strings |
| SWF (FWS / CWS / ZWS) | the decompressed Flash tag stream |
| HTML, Word/Excel 2003 flat XML | inline base64 assets (a `data:` URI image, a base64 element body), through `markup_embedded_payloads` rather than `walk` |
| AI models | Python pickle opcodes (surfaced, never executed), in a `.npy` file or a zlib-compressed joblib model too, and the safetensors header |
| DICOM | the data set of the deflated transfer syntax, inflated |
| Microsoft Script Encoder | the plaintext of `#@~^`-encoded VBScript/JScript |
| AutoCAD DXF (ASCII and binary, from R12 to the 2018 format, the latest) | the object an OLE2FRAME embeds, which the file holds as hexadecimal (the compound file, then opened as OLE), and any other binary chunk that is a whole file of a known kind |
| AutoCAD DWG (the formats of R13, R14, 2000, 2004, 2007, 2010, 2013 and 2018, the latest, which AutoCAD 2027 still writes) | the preview images: the bitmap, which the file holds without the header of a BMP file, as a BMP file; a Windows metafile or PNG as it is. The object each OLE2FRAME embeds, as its compound file; a drawing whose objects cannot be read is reported as not fully examined. A drawing of AutoCAD 2.1 to R12 embeds none of these: it is read, its links to other drawings (R11 on) are told, and one that is damaged or holds an entity of an unknown type is reported; an older one is reported as not examined |

## Encryption support

exav-unpack decrypts these with the passwords it is given, then with the
built-in ones where the table names some:

| Container | Schemes decrypted | Tried besides the given passwords |
|---|---|---|
| ZIP | ZipCrypto, WinZip AES-128/192/256 | `infected`, `virus`, `malware`, `password`, `123456` (the malware-sharing convention) |
| 7z | AES-256 (SHA-256 KDF), including encrypted headers; the result is CRC-checked | none |
| RAR | RAR5 AES-256 and RAR 2.9-4 AES-128, including encrypted headers (`rar -hp`); the result is CRC-checked | `infected`, `virus`, `malware`, `password`, `123456` |
| PDF | standard security handler, RC4 and AES | the empty user password, first |
| DMG | encrypted UDIF | none |
| Office | legacy Excel `.xls` (RC4, RC4 CryptoAPI, XOR obfuscation); OOXML `.docx`/`.xlsx`/`.pptx` (AES, standard and agile) | `VelvetSweatshop` (Excel's no-prompt default) and the empty password |
| ARJ | garbled (`arj -g`) and GOST-40 members, checked against the member's CRC-32 | `infected`, `virus`, `malware`, `password`, `123456` (with the `decrypt` feature) |

Content that is still encrypted after that comes back as an unsupported
member marked encrypted, never as ciphertext passed off as content. That
covers a wrong or missing password, and the schemes exav-unpack detects but
does not decrypt: RAR 2.0's own cipher, PKWARE Strong Encryption, encrypted
ALZ and EGG members, ARJ GOST-256, encrypted legacy Word `.doc`, encrypted
OpenDocument files, S/MIME and PGP encrypted messages, rights-managed Office
files and messages (`.rpmsg`), and LUKS, BitLocker and Apple Encrypted Archive
images.

The passwords are `Budget::passwords` in the crate, `-P` on the command
(repeatable). The scanner's pool, built from its flags and `.pwdb` databases,
is on its [Supported formats](/scanner/reference/formats/#encryption-and-passwords)
page.

ARJ decryption comes with the `arj` feature; the rest needs the `decrypt`
feature, on by default (see [the crate's features](/unpack/rust/#features)).
Without it, that content is reported as encrypted.
