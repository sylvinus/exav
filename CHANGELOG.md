# Changelog

Notable changes per release. Dates are release dates; the format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) loosely, and versions
follow [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.0.5] - 2026-12-31

exav now scans files over HTTP, reads PDFs as other readers do, and opens more
formats. A file it could not examine whole is still never called clean. The
daemon can send back a thumbnail with its verdict. The file viewer draws PDFs
and Word, Excel and PowerPoint files with exav's own engines, the same ones the
server draws with.

### Breaking changes

- **Viewer: Word, Excel and PowerPoint files are drawn by exav's own engine**,
  no longer by `@silurus/ooxml`: that peer dependency and the `useGoogleFonts`
  option are gone. Slides and sheets can be searched, slides have a list at the
  side, and a long document shows its first pages before the rest is read.
- **Viewer: the sandboxed frame's policy is tighter** (`style-src 'self'`,
  `trusted-types exav-worker`). A host that sends its own copy of the header
  takes the new one from the security page.
- **Viewer: a `fontsUrl` of drawings on another origin** has to be allowed by the
  page's `connect-src`.

- **clamd under the worker pool**: one process holds the connections and hands a
  worker one command, received whole, so idle sessions and slow uploads no
  longer take a worker. `?max-connections=` (128) now applies there. A
  connection past it, or a command that no worker is free to take, waits
  `?queue-secs=` (30), then gets an `ERROR` line, counted in
  `exav_clamd_refused_total`. `--max-scan-secs` no longer counts the upload, and
  `--max-jobs-per-worker` counts commands.
- **Encrypted content is `PASSWORD-PROTECTED`** in more formats: S/MIME and PGP
  mail, Office files under rights management, `.rpmsg`, and LUKS, BitLocker and
  Apple Encrypted Archive images. A mail server that lets encrypted mail through
  sets `--partial-as password-protected=ok`.
- **`--partial-as` judges every reason an object has**, and the strictest answer
  wins: letting `password-protected` through no longer passes a file that also
  has unscannable or over-limit content.
- **On Linux, exav gives up the right to start a program** and to load new
  machine code, in every mode. `--no-sandbox` keeps it.
- **Defaults**: `--max-page-assets` is 256 (was 16). `--workers N`, and so
  `EXAV_WORKERS`, scans N files of a folder at once, one if not given. Stopped by
  `--max-scan-secs`, such a scan prints the results it has and names the files
  it did not scan.
- **Signature files**: one that cannot be opened is left out with a warning, at
  start and at each reload, unless it is named on the command line. A `.cvd` or
  `.cld` that does not unpack whole is refused, where it could load fewer
  signatures without an error.
- **YARA**: a `global` rule applies to the rules of its own file, not to every
  file loaded, and `0 of them` means that none is there, as in yara-x, where it
  was always true.
- **`@exav/unpack-wasm`**: a limit that makes no sense (negative, a fraction,
  not a number) or an unknown name in `limits` is an error, and `Infinity` lifts
  a limit other than `maxRecursion`. Both were ignored.
- **Output**: control characters and text-direction marks in file names are
  written as codes (`\n`, `\x1b`, `\u{202e}`) by every command, in the logs and
  by the daemon. A folder scan names what it does not scan: `Symbolic link`, and
  `Not supported file type` for a FIFO, a socket or a device.
- **Libraries**:
  - exav-unpack: `text::extract_drawn`, `Scene` and its parts (`Clip`, `Fill`,
    `FillRule`, `Gap`, `Picture`, `SOFT_MASK`) are gone. The text of a PDF and
    its feature `text-pdf` are exav-render's: `text::extract_pdf`, which hands
    each page to a `PdfPages`, is in `exav_render::text`, and `text::Kind::Pdf`
    is gone. `text::extract` takes an `Access`, and
    `also_reads_as` returns a `Vec`. `LimitHit::also` holds the second reason
    of a container that is both damaged and cut by a limit.
  - exav-core: `ScanReport::also_partial` and `AllMatchOutcome::Several` carry
    the other reasons a scan is partial (`also_partial` in the JSON of the WASI
    module too). `CvdLimits::max_files` is gone, and `Phishing::add_text` returns
    the kinds of lines it skipped.
  - exav-render: `scene` and `pdf_image` are gone, and `qr::search`,
    `text::visible_text` and `text::document` take other arguments.
- **Build options renamed**: `visible-text`, `visible-text-pdf` and
  `visible-text-office` of `exav` and `exav-core` are now `text`, `text-pdf` and
  `text-office`, as in `exav-grep` and `exav-render`. Those that only tests and
  debugging use start with `_`: `unstable-internals` is `_unstable-internals`,
  `testing-faults` is `_testing-faults`.
- **Viewer: PDFs are drawn by exav's own engine** and pdf.js is gone:
  `pdfjs-dist` is no longer needed, there is no engine option, and
  `createPdfEngine`, `documentOptions`, `pdfjsAssetDir` and `pdfjsWasmDir` are
  no longer exported. It needs Safari 16.4, Chrome or Edge 109, Firefox
  115 or later. The first PDF downloads about 1.4 MB compressed. `PdfLink.dest`
  and `LoadedPdf.destination()` are string ids of the document. If you copy the
  package's files yourself, add `wasm/cmaps.brotli` and `wasm/Foxit*.pfb`.
- **Viewer: the npm package holds each engine and font once.** If you copy
  `dist/frame/app/` by hand, copy into it `wasm/*_bg.wasm` too, and into its
  `fonts/` `assets/fonts/*.woff2`, `wasm/cmaps.brotli` and `wasm/Foxit*.pfb`:
  without the engines the sandboxed viewer opens no file, and the console names
  what is missing. The Vite plugin and `exav-viewer-assets --frame` do it.
- **Viewer: frame protocol 10**: publish the frame of the same version. One
  limit on what the frame sends, `maxWorkPerSecond` (500,000, `0` for none),
  replaces `maxMessageBytes`, `maxMessageItems`, `maxMessagesPerSecond` and
  `maxItemsPerSecond`.
- **Viewer: `allPlugins()` has every format**, with DOC, XLS, PPT, RTF,
  OpenDocument and iWork files. If you copy `dist` by hand, publish their
  converters too; a page downloads one only when such a file is opened.
- **Viewer: Ctrl+F (Cmd+F on a Mac) opens the find** of a file that has one when
  the keyboard is in the viewer; `findKey={false}` leaves it to the browser. The
  side panel of a PDF starts folded without an outline of two entries or more.
- **`.exavdb` is format version 6**: build a prebuilt database again with
  `exav -d <signatures> --build-db <file.exavdb>`. An older file is refused; a
  running daemon keeps the database it has.
- **A packed program that was not unpacked whole is `PARTIAL`**
  (`UNSCANNABLE`, with the cause), where part of it recovered gave `OK`. Every
  program a packer places in memory is scanned, no longer the first four.

### Added

- **HTTP server**: `--listen http://…` (TCP or a Unix socket) takes a file as
  the body of `POST /api/v1.0/scan` and answers with its verdict as JSON: `200`
  clean, `406` found, `422` partial, `500` error, with its SHA-256.
  `?keepalive=SECS` for long scans. It has no password; keep it on a private network or behind a
  proxy. It is described in OpenAPI 3.1, at `exav.org/openapi.json`.
- **Thumbnails from the daemon** (`--thumbnail`, build feature `thumbnail`; off
  by default): `EXINSTREAM THUMBNAIL=256` or `/api/v1.0/scan?thumbnail_size=256`
  adds a PNG to the verdict, `EXTHUMBNAIL` or `/api/v1.0/thumbnail` draws without
  scanning. They are drawn in the pool's workers, and never for a detection. The
  Docker image and the release binaries are built with them; `--thumbnail` or
  `EXAV_THUMBNAIL=1` turns them on.
- **The parts of `exav-render` are crates of their own**, for a program that
  wants one format: `exav-render-pdf`, `exav-render-cad`, `exav-render-docx`,
  `exav-render-xlsx` and `exav-render-pptx`. `exav-render` keeps its paths and
  features.
- **Word, Excel and PowerPoint pages**: `exav-render` draws them, thumbnails
  included. The features are `docx`, `xlsx` and `pptx`, or `office-draw` for all
  three (off by default); an `exav` built with `thumbnail` has them. The memory a document takes once
  laid out counts towards the limit: past it, the pages read so far are drawn. A
  page, slide or sheet drawn in part, or with characters in no font, says so, in
  the viewer too.
- **Guides**: checking files as they are opened on Linux (ClamAV's `clamonacc`
  with the exav daemon), and mail servers (Rspamd and Postfix).
- **More files are opened**: signed and compressed S/MIME (`.p7m`, `.p7z`; the
  signature is not checked), the alternate data streams of NTFS, AppImage,
  Electron's `asar`, VirtualBox (VDI) and Android sparse disk images, deflated
  DICOM, and the pickles in NumPy `.npy` files and compressed joblib models.
- **More files are recognised** and end `PARTIAL`: PyInstaller and single-file
  .NET programs, Outlook data files (PST, OST), XFS, btrfs, LVM, E01, ZPAQ,
  UHARC, FreeArc, lzop, Apple Archive and signed binary PGP messages.
- **Limits for one format**: `--max-members 10000,ntfs=1000000`, and the same for
  `--max-object-bytes` and `--max-compression-ratio`, in `exav`, `exav-grep`,
  `exav-qr` and `exav-unpack`. Library: `Limits::per_format` and
  `exav_unpack::limit_args`.
- **The last fixed limits are settings**, each with `off`:
  `--max-request-files` (1024), `--max-database-bytes` (2G),
  `--max-update-bytes` (4G) and `--update-timeout-secs` (300).
- **`--allow-reload on|off`** (on): off, the clamd `RELOAD` command is refused.
- **Arithmetic-coded JPEGs** are shown, in PDF, DICOM and RAW files too, and
  hashed for `fuzzy_img#`.
- **`--qr` reads every kind of file that exav draws, in the same way**: each page
  of a PDF (feature `text-pdf`) or an Office file (`office-draw`) and each
  layout of a DWG or DXF (`text-pdf`) is drawn whole and searched, and a camera
  RAW file is searched in its sensor data as well as its previews. `--qr` stays
  off by default, and its cost is in the documentation.
- **The release binaries and the Docker image are built with every feature**
  (`--features full`): they fetch signatures and URLs, match the text of PDFs and
  older Office files, and can draw thumbnails. They are larger for it, and can
  detect more in those files. `cargo install exav` stays the small build.
- **`--json` names the member a detection is in** (`location`), and so does `-v`.
- **DWG files of releases before R13** (AutoCAD 2.1 to R12) are scanned, drawn and
  searched.
- **ICAP reads `Content-Encoding`**: a `gzip`, `deflate`, `br` or `zstd` body is
  scanned decoded, as well as the bytes as they came. One that does not decode
  to its end, or in another coding, is `PARTIAL`.
- **ICAP scans each file of a web form** (`multipart/form-data`) on its own,
  beside the whole body, so that hash signatures match it.
- **ClamAV hash signatures match programs unpacked from MEW, Upack and Yoda's
  Crypter**, and an allowlist entry (`.fp`, `.sfp`) made from the file clamscan
  unpacks clears the program.
- **YARA**: `.len()` on a string of a module, `dotnet.classes`,
  `dotnet.typelib`, `dotnet.assembly.culture` and `dotnet.resources[].length`,
  and deeper parentheses.
- **`exav-render`, a new command in the releases**: `exav-render FILE -o page.png`
  draws the pages of a PDF or of a Word, Excel, PowerPoint or OpenDocument file,
  or a DWG or DXF drawing, into PNG files, within limits on output, memory and
  time, and says what it could not show. `--view` takes a region, sizes, a layout
  or layers as JSON, `--fonts DIR` fonts the file does not hold, and
  `--xrefs DIR` the drawings a plan refers to. The library draws them too
  (features `pdf`, `docx`, `xlsx`, `pptx` and `cad-draw`).
- **Thumbnails**: `exav-render FILE -o small.png --thumbnail 320x180` writes a
  small PNG of an image, a camera RAW file, a PDF, an Office file or a DWG or DXF
  drawing, as does `exav_render::thumbnail` (feature `thumbnail`).
- **`exav_render::pdf_model`** (feature `pdf`) gives a PDF's links, outline, page
  labels, layers, notes, form fields, structure tree and properties as data.
- **`@exav/fonts` and `@exav/fonts-cjk`**, two new npm packages with versions of
  their own (0.1.0): fonts for documents that do not hold theirs. The first has
  Arabic, Thai, Indic and other scripts, symbols, mathematics and emoji (one
  colour); the second, much larger, has Chinese, Japanese and Korean. The viewer
  uses one or both with `pdf({ fonts: { url } })`, an address or a list.
- **Calibri and Cambria are drawn with Carlito and Caladea**, which have their
  widths: built into `exav-render`, and in `@exav/fonts` for the viewer.
- **Viewer: electronic invoices** (UBL invoices and credit notes, self-billed
  and freight ones too; CII and so XRechnung; ZUGFeRD 1.0; FatturaPA) open as
  a page laid out like a paper invoice (`@exav/viewer/invoice`), signed ones
  (`.p7m`) too, with their attached files. The XML is one button away, and what
  the page does not show is counted.
- **Viewer: STEP models** (`.stp`, `.step`, `.stpz`; `@exav/viewer/step`): parts
  and assemblies with their colours and names, without dimensions and tolerances.
- **Viewer: DICOM images** (`@exav/viewer/dicom`), not for diagnosis: the frames,
  window and level, and the data elements, with those that can identify the
  patient folded.
- **Viewer: PDFs** ask for their password, can be searched
  (`controllers.find`), and have a page box, comments (`controllers.comments`;
  `pdf({ comments: false })` turns them off) and layers
  (`controllers.layers`). A tagged PDF gives screen readers its structure.
  `printPictures` prints each page on paper of its own size. A file read by
  ranges is fetched as its pages need it.
- **Viewer: 28 more languages**. All but English are now fetched when they are
  asked for, and `MESSAGES` holds English alone. Among the new ones are
  Italian, Portuguese, Polish, Ukrainian, Chinese, Japanese, and Arabic and
  Persian with the UI laid out from the right (`LANGUAGES`, `loadLanguage`). An
  app can bundle those it wants (`addLanguage`, `@exav/viewer/locales/<code>`).
- **Viewer: a print button** for every format drawn as pages. A spreadsheet is
  printed on the pages its own settings make.
- **Viewer: slides** can be presented in full screen, and show their speaker notes.
- **Viewer: spreadsheets** have a bar with the selected cell's formula or whole
  value, colour scales, data bars and icon sets; Shift and Ctrl+A select
  columns, rows and all; a file opens on the sheet it was saved on, with its tab
  colours and its hidden sheets marked.
- **Viewer: the files inside a PDF** are listed in the side panel, opened in the
  viewer or downloaded (`controllers.attachments`;
  `pdf({ attachments: false })` turns them off, `maxAttachments` and
  `maxAttachmentBytes` bound them).
- **Viewer: comments of Word files** are listed, with their replies and whether
  they are resolved, by a button shown when there are some
  (`docx({ comments: false })` leaves them out).
- **Viewer: Word, Excel and PowerPoint files with a password** (DOCX, XLSX, PPTX)
  open, and so do AVIF pictures.
- **Colour profiles are applied** when a TIFF, BMP, JPEG 2000, JPEG XL or camera
  RAW preview is shown (viewer and `exav_render::image::decode_any`, feature
  `icc`), CMYK ones included; image hashes do not change.

### Changed

- **Faster**: ClamAV's signature directory loads in 7 s where it took 11 (three
  cores, about 6% more memory at the peak), and its `.exavdb` takes 170 MB less
  memory to load. A 64 MiB file against a large YARA rule set takes 64 s where it
  took 145. `lh5` and `lh7` archives decode about twice as fast. YARA `nocase`
  strings, PCREs with a backreference and `exav-grep` over many small files are
  faster too.
- **PDFs are read as other readers read them.** One parser and one drawing
  engine serve the scanner, `exav-render` and the viewer. Damaged tables,
  strings, streams, fonts and pages are repaired as pdf.js does, and where two
  readings give different content the scanner reads both. `BrotliDecode` streams
  are decoded. The engine shows spot inks as print does, and overprint in files
  that claim PDF/X, composites CMYK transparency groups painted in inks, and
  follows rendering intents. A page that is listed and cannot be read keeps its
  place, blank, and is reported.
- **The visible text of a PDF** holds stamps, notes, form values and layers
  hidden by default, keeps words whole in more fonts, and is read with the
  passwords given. What cannot be read makes the scan `PARTIAL`.
- **`--qr` sees the pages of a PDF as a reader does**, codes under a clip, a blend
  or a transparency and those of hidden layers included. A layer hidden by
  default no longer makes the scan `PARTIAL`. `--max-qr-millis` covers the
  decoding of an image too, and `--max-qr-draw-ops` counts polygons only.
- **A progressive JPEG counts for all the memory it takes**: one over about 40
  megapixels needs `--max-object-bytes 512M` for a thumbnail or `--qr`.
- **The updater leaves a server that refuses it alone** for as long as its
  `Retry-After` says, else longer at each refusal, a day at most
  (`--max-update-backoff-secs`, 86400). Library: `exav_update::Refused`.
- **Reloads**: one asked while the workers of an earlier one finish waits for
  them, so there are never more than two generations.
- **`EXINSTREAM MULTI`** is no longer refused for its size: past
  `--spill-threshold-bytes` its files spill to disk. The daemon raises its soft
  limit on open files to the hard one.
- **A stop is graceful**: the first `SIGTERM`, `SIGINT` or `SHUTDOWN` refuses new
  connections, lets the running scans finish and exits 0. What is not done after
  `--shutdown-wait-secs` (8) is answered with an `ERROR`, or `503` over ICAP; a
  second signal does so at once. The health address answers `/readyz`, which
  fails from the first signal. The Helm chart keeps a pod serving for
  `preStopSleepSeconds` (5) while its Service lets go of it, and the systemd unit
  signals the supervisor alone.
- **The ICAP `ISTag` changes with any edit of a signature file**, or of a setting
  that changes an answer.
- **HTML typing follows ClamAV 1.5.5**: a tag name is read whole (`<scripts>` is
  not HTML), and XML or SVG is no page for its `<title>` or `<style>`.
- **ARJ**: the usual archive passwords are tried, and `--max-kdf-rounds` applies.
- **Fewer dependencies**: the LHA decoder is exav's own, and the YARA rule parser
  is a cut copy of yara-x-parser 1.25.0 (11 crates fewer). The viewer's modules
  are built from more of them, 113 where it was 67, for the PDF engine.
- **Cargo features removed**: `rar5-crc-check` (exav-unpack), which did nothing,
  and `vp-debug` (exav-render), a debug print.
- **Releases**: binaries and images are built with exactly the versions of
  Cargo.lock, and checked to hold no call that starts another program. The
  `latest` image is the highest version, whichever was built last. The image
  holds the licence and the notices.
- **Viewer**: a side panel folded or opened by hand stays so for the next files.
  A time limit of 0 is no time limit, for every format. The sandboxed viewer asks
  about a link in the viewer's language. Curved faces of IFC models have no
  creases. `pdf({ maxKeptPictureBytes })` bounds the pictures kept for zooming
  (512 MiB). 3D models show the colours of their file, and parts without one are
  a lighter grey. A camera RAW photo that has no preview and no tone curve of its
  own gets a standard contrast curve.

### Fixed

- **Signatures that could not match**: `.crb` entries with a serial, `.cdb`
  lines for any container or for Office files, whole-word patterns with a gap or
  in wide text, and logical expressions that mix `&` and `|` or count a group
  with an `&`. An ignored signature no longer hides another that matches the
  same file. Malformed signature lines are left out and counted.
- **The `(B)`, `(L)` and `(W)` markers of ClamAV signatures**, for the edge of a
  word or a line, count. They were skipped, so a signature could match inside a
  longer word.
- **A build without `phishing` or `dlp`** refuses `--detect phishing` (and `all`),
  `--dlp-credit-cards` and `--dlp-ssns`, where it scanned as if they were off.
- **YARA**: an invalid `base64` alphabet is an error instead of a crash, a rule
  cut by the step limit does not match, and `of` a set that names no pattern is
  refused.
- **The PE emulator follows Windows and the Intel manual more closely**:
  exceptions resume at the right instruction, segment overrides reach string
  operations, x87 moves keep every bit, about twenty API calls answer as
  documented, and work done inside them counts against the step limit. It also
  takes the hardware breakpoints a program sets and names the exports of more
  system DLLs, so more packed programs are unpacked whole.
- **`--log` on an ICAP listener** holds the objects blocked and those that
  `--partial-as ok` let through. It stayed empty.
- **`exav-grep -l` and `-c`** no longer slow down with the square of the number
  of matching members of an archive.
- **Said `OK` or nothing, now `PARTIAL`**: an archive or a program found at the
  last level of `--max-unpack-depth`, a file that starts as a ZIP and holds
  nothing readable, an encrypted OpenDocument, a filesystem image, ISO or XAR
  whose directory cannot be read, a VBA module that cannot be decompressed, and
  a cut or damaged picture that `--qr` reads.
- **Wrongly `PARTIAL`**: many links in a document without `--detect phishing`, a
  large text that starts like a mail, a cabinet stored in pieces in an MSI, and
  a large text on which a PCRE with a backreference used up
  `--max-regex-steps`. A 7z method that is not read is `UNSCANNABLE`, not
  `PASSWORD-PROTECTED`.
- **More files that are two things at once are read as both**: archives, PDFs and
  disc images inside or after another format.
- **Encrypted PDFs**: scripts and links kept in object streams are found when a
  stream's length is a reference.
- **STEP and IFC**: the text of repeated, complex and damaged records is scanned.
- **Memory and time are bounded** on more damaged or hostile files: PDF, DWG,
  STEP, IFC and TIFF files that name one part many times, JPEG 2000, JBIG2 and
  progressive JPEG pictures, IFC models with many costly booleans, drawings with
  deeply nested blocks, RAR5, CAB sets, mail with very many headers, and very
  long names in compound files, WIM, TNEF, tar and filesystem images. So is the
  reading of scripts made of numbers or of one very long name.
- **QR codes in JPEG and TIFF files** are read by `exav-qr` and `exav-grep --qr`,
  which read none and did not say so.
- **Mail**: yEnc attachments, uuencoded files in a large mail, the compressed RTF
  bodies of Outlook messages and the objects in TNEF properties are scanned. A
  binary file sent as text is scanned with its own bytes. A multipart whose
  `boundary` has no `;` before it is taken apart, and so are all the parts of a
  mail with forwarded mails inside each other.
- **Web pages and scripts**: every `data:` URI and more base64 runs are decoded,
  and signatures match pages in UTF-16, padded with NUL bytes or with bytes above
  0x7F as they match others.
- **ZIP**: sizes, names and counts are read as `unzip` reads them, members of an
  archive without a directory are all scanned and tried with passwords, and a
  large archive cut short has its members scanned. An archive without a directory
  found inside another file is read whatever its first header's version and
  flags. ZIP signatures met by chance no longer count toward
  `--max-carved-archives`, and one no longer has a large file read twice.
- **RAR, 7z, CAB, ARJ, AutoIt and `.lzma`**: a set that lacks a volume is not
  taken as whole, a file cut short is scanned up to the cut, the checksum of a
  7z folder with one file is checked, and cabinets that reserve bytes in each
  block are read right.
- **LHA, compressed RTF and cabinets with stored blocks**: files are read whole
  whatever sizes the headers give, and a cabinet block shorter than it says is
  reported.
- **PDF**: an object that follows one with an unended string or dictionary is
  read, as are more pages and objects of damaged files. An embedded font that
  cannot be read is reported.
- **Disk images**: the part of a cut block that is in the file is read, and what is
  read to find the files of a filesystem counts toward the limits.
- **NTFS**: a file whose data is listed only in an extension record is scanned.
  Data outside its record or the volume is reported.
- **MEW** programs are unpacked to their entry point.
- **PDF attachments with an encryption of their own** are decrypted with it, or
  reported while the rest of the file is scanned.
- **PCRE signatures** with a conditional (`(?(1)...)`), a back reference or an
  atomic group could miss what they describe, and those with a lookbehind of
  variable length left the scan incomplete. **`HandlerType:`** signatures re-type
  a text file.
- **ClamAV bytecode**: a program can seek backwards.
- **YARA**: a syntax error in a rule leaves out that rule and those that use it,
  each named at start with its line, where it left out every rule of the file. The
  file is still left out, and named, when the rule is `global` or the place where
  it ends is not clear.
- **`fuzzy_img#`**: a TIFF whose JPEG strip has large quantisation values is
  hashed as `sigtool` does, and so are damaged JPEGs. A picture `sigtool` refuses
  is hashed as the viewer shows it. One that nothing decodes is `PARTIAL`.
- **`--qr` reads GS1 codes and the codes of a set** (structured append).
- **clamd**: each reply of a session over TCP came some 45 ms late. A client whose
  worker is killed is told `ERROR`, where the connection was closed without a
  word. `EXINSTREAM MULTI` answers in valid JSON whatever its file names hold,
  and `EXINSTREAM` refuses an option that it does not know.
- **ICAP** decides on the whole object: a preview is no longer scanned on its own.
  An object whose temporary file fails (a full disk) is blocked as an error,
  where the connection was cut.
- **The daemon goes on** when a worker cannot be forked or a thread cannot start,
  and a `.exavdb` loads without more threads.
- **URL scans ask for the object's own bytes** (`Accept-Encoding: identity`), and
  a range answer that is not what its headers say is an error.
- **Signature lines that are not read are counted**: `.pdb` and `.gdb` lines of a
  kind other than `H:`, and dangling links in a signature folder (`exav -v`).
- **Command line**: a run that `--max-scan-secs` ends keeps the exit code of what
  it reported, with `--all-matches` and `--profile` too. `--build-db` refuses
  paths to scan, which it ignored, and what follows `--` is always a path.
  `EXAV_PARTIAL_AS` and `EXAV_SEND_AS` no longer stop a run they do not apply to.
- **A split archive whose name is not UTF-8** is joined by the command and the
  client, as by the daemon.
- **Two updaters that share a folder from two containers** no longer write the
  same temporary file.
- **`exav-grep --text`** says why a document's text was cut.
- **`@exav/unpack-wasm`**: a Worker whose decoder crashed is replaced, and
  `archive.close()` returns after a crash. After a crash in the page, the next
  archives are read in a Worker, from a copy of the bytes; a `{ read, size }`
  source, archives already open in the page and the synchronous functions such
  as `detectFormat` report an error instead. A Worker that cannot start is
  reported as such. The last line of a listing cut by a limit says why in
  `unsupported`.
- **Viewer**: `prefetch` fetches all that a file of each format needs to open
  offline, the engines and converters included, not the code alone, and works
  in `createSandboxedViewer()`, where it did nothing. `pdf({ drag })` works in the
  sandboxed frame. A document put in place of one that failed shows. In the
  dialog, Left and Right scroll a wide PDF before they change the file. The
  sandboxed viewer keeps its controls for a PDF with a very long page label or a
  very large page, and lifting one of three fingers no longer makes a drawing
  jump.
- **Viewer, ZIP read by ranges**: a member that crashes the decoder fails alone.
  The next one is read by a new worker, under what is left of the archive's
  extraction limit.
- **Viewer**: a PDF whose worker does not load is reported as an error, where
  it stayed on "loading".
- **Viewer, keyboard**: closing the dialog gives the focus back to the button that
  opened it, a member opened from an archive has it on the button that goes back,
  and text files, drawings and models show it.
- **Viewer, models and drawings**: a drawing that another refers to in two places
  is drawn in both, a DWG layout picked while another is drawn is the one shown,
  an IFC object whose name has a `\S\'` is not left out, and a 3MF model with a
  bare `&` in a text opens.
- **DWG and DXF drawings**: far off and frozen objects no longer shrink the first
  view (what lies outside it is counted), sheets with no page size set are framed,
  MTEXT indents, tabs, line breaks, paragraph spacing and justification are right
  (also in files saved for older releases), as are arrow and definition point
  sizes, text in the simplex and roman fonts takes their widths, and stacked
  fractions, loose attribute definitions and the names of missing images show.
- **IFC geometry**: faces with several holes, openings in walls made of parts,
  cuts that removed most of a part, and some shapes that were not drawn.
- **glTF and 3MF**: default morph targets, triangle strips and fans, repeated
  instances and old Cura 3MF files are drawn, glTF normal maps are no longer
  lit upside down, and what keeps a model from being drawn is named.
- **glTF materials**: metal and rough factors, white, specular and glossiness,
  index of refraction, specular, clearcoat and sparse indices are drawn, and
  KTX2 textures and effects that are not drawn are named.
- **Viewer, RAW and Markdown**: a 16-bit preview of low values is no longer
  black, a DNG with several rows to a JPEG line is developed, a picture that is
  only a thumbnail says so, and a backslash in a link stays one.
- **Pictures as shown**: a subsampled JPEG 2000 has its right shape, 32-bit
  colour TIFFs and the YCbCr range of a TIFF are read right, a GIF with an
  unknown extension opens (for `--qr` too) and one made of several images is
  shown whole, a JPEG XL with more than two extra channels opens, and signed JPX
  images of fewer than 8 bits in a PDF have their right levels. A JPEG with 2x2 sampling and a scan for each component, or
  with luma sampled below chroma, has its right blocks and colours. A developed
  DNG has the exposure, tone curve and corrections its file states (opcode
  lists), TIFFs of 2, 4, 12, 14 and 24 bits open, and a bare JPEG 2000
  codestream of four unlike components is shown in grey.

## [0.0.4] - 2026-12-22

exav 0.0.4 scans more, and says more clearly what it could not scan. It unpacks
more packed programs, gives yara-x's values in YARA's `pe`, `elf` and `dotnet`
modules, and reads large files in place in more formats. Limits that were fixed
in the code are now settings, and a scan names the one it reached.

ICAP scans now run in the worker pool, each with its own memory and time limits.
exav reads ZIP, PE and ELF files with its own code, so it depends on fewer
crates. The file viewer draws 3D models with their materials and textures, and
opens 3MF, Apple Pages and camera RAW files.

### Highlights

- **Every limit is a setting, and a scan names the one it reached.** New:
  `--max-yara-steps`, `--max-pe-stub-steps`, `--max-pe-idle-steps`,
  `--max-bytecode-steps`, `--max-kdf-rounds`, `--max-page-links` and the
  `--max-qr-*` bounds. The limits readers kept inside (xar, xz, DMG,
  SquashFS, EROFS, rpm, NTFS and ext runs, the entries of ARC, ZOO,
  InstallShield and WIM) follow `--max-object-bytes`, `--max-members` and the
  cache settings.
- **Large files read where they lie, in more formats.** RAR archives with
  encrypted members or headers, NSIS, AutoIt and UPX data, the stubs of packed
  programs, encrypted Office packages and mailboxes are read in place past
  `--max-object-bytes`, and a compressed member that no spill file takes is
  scanned whole.
- **ZIP, PE, ELF, HMAC and PBKDF2 read by exav's own code**: `zip`, `goblin`,
  `scroll`, `plain`, `hmac`, `pbkdf2`, `cmov` and `ctutils` are out of the
  tree.
- **YARA agrees with yara-x on damaged files too.** The `pe`, `elf` and
  `dotnet` modules give its values, with the constants and functions they
  lacked.
- **More packed programs unpacked**: Petite, FSG, NsPack, Exe32pack, programs
  packed twice, UPX's LZMA method on Windows programs and UPX on Linux AArch64.
- **QR codes in more places** (`--qr`): the codes a PDF's pages draw, every
  frame of an animation or icon file, and light-on-dark codes. JPEG, TIFF and
  camera RAW files are containers: their thumbnails, pages and previews are
  members that signatures, YARA and `--qr` reach.
- **The viewer draws models with their materials and textures** (glTF, OBJ,
  3MF), opens 3MF files and PLY point clouds, shows a Part panel and the
  properties of an IFC element, finds text in drawings, takes the keyboard on
  its canvases and develops camera RAW files from their sensor data.
- **ICAP scans run in the worker pool**, as clamd's do, `icap://` alone
  included: each scan has a worker's memory and time limits, one that crashes
  is answered with the block page and its connection stays open, and a busy
  pool answers `503` after `?queue-secs=`.
- **Formats and daemon**: Inno Setup 6.4.2 to 7.1.0 installers, 3MF models,
  Apple Pages files, and the parts of a mail in `exav-unpack` and `exav-grep`;
  the daemon listens on several addresses of a protocol and serves
  `GET /healthz` and a Prometheus `GET /metrics`.
- **Released files hold no path of the machine that built them**, and a gate
  refuses a release that does.

### Breaking changes

- ICAP: `icap://` alone starts the worker pool, as `clamd://` does, so a scan
  that ran without a limit stops at `--max-scan-secs` (120 s) and
  `--max-process-bytes`, and the memory of the host is divided between the
  workers. `--workers threads` keeps the one process.
- Defaults: `--max-hole-bytes` is 10G, not 64G (so is
  `exav_unpack::Limits::default()`; exav-unpack's own command keeps 64G), as the
  holes of a sparse file in a filesystem image cost the matcher what the same
  bytes of data cost; exav-unpack's cache block `source::BLOCK_SIZE`, the default
  of its `--object-cache-block-bytes`, is 1 MiB, not 64 KiB
  (`@exav/unpack-wasm` keeps 64 KiB); the emulator's budget for one packed
  executable is 1,000,000,000 instructions, not 120,000,000, and its idle window
  64,000,000, not 8,000,000; the viewer's `archive()` takes 20,000 members, not
  5,000.
- exav-pe-emu: `--ticks` is replaced by `--max-pe-stub-steps` and
  `--max-pe-idle-steps`, and `EmuLimits::default()` has a budget of
  1,000,000,000, not 200,000,000.
- Libraries: PE files are read by `exav_pe_emu::pe` and `exav_unpack::pe` is
  gone; `exav_unpack::tree::Typing::scanner` is `Typing::messages` and
  `Typing::flash`; in exav-grep `Event`'s `path` is bytes and `search_bytes`
  takes its label as bytes; `exav_render::qr::wants` and `search` take the
  object's name (`search` also the unpack limits) and
  `exav_render::markdown::visible_text` the bound on links;
  `exav_core::phishing::scan_complete` takes the most allow-list lookups, and
  `exav_core::bytecode::exec::WriteLimits` has a `frame`.
- Output: the scan totals in the daemon's log are labelled `daemon` (ICAP alone
  wrote `icap`: a log reader matching `exav: icap: SCANSTATS` now matches
  `exav: daemon: SCANSTATS`); a mailbox's members are named
  `mbox-K/email-part-N`; `--detect packed` names a UPX file the UPX reader
  could not unpack `Heuristics.Packed.UPX` (it was `Heuristics.Packed.upx`);
  exav-grep and exav-qr write a file name or a matching line that is not UTF-8
  as its own bytes, where they wrote U+FFFD.
- Exit statuses and verdicts: `exav-unpack -r` on an archive inside another
  whose own bytes were decoded only in part is an error, as without `-r`; a
  RAR block header that does not parse ends the walk with an error after the
  members before it (`exav-unpack` prints it and exits 2), where a
  `rar-damaged-header` member was listed; a ZIP member that decodes in full but
  whose CRC disagrees no longer makes the scan `PARTIAL`.
- Viewer: frame protocol 9 (it was 7), so the page and the frame must come from
  the same release. The 3D, IFC and DWG/DXF canvases take the keyboard focus
  and the arrow keys: `arrows: "dialog"` on `ViewerDialog` gives Left and Right
  back to the dialog, `arrowKeys: "vertical"` leaves them to the page, and
  `keyboard: false` makes a canvas take no key.
- `qr` is a default feature of `exav` and `exav-grep`: `cargo install
  exav-grep` installs `exav-qr` too, and the binaries grow by about 0.5 MB
  (`exav`) and 2.3 MB (`exav-grep`). `--qr` is still off unless given.

### Added

- Limits, each with its `EXAV_*` variable and `off`, that were fixed in the
  code, in exav, exav-grep and exav-qr unless said: `--max-yara-steps` (the
  steps the conditions of the YARA rules may take in one scan, 20,000,000, also
  under `--clamav-compat`; exav only; `ScanOptions::max_yara_steps`),
  `--max-pe-stub-steps` (the instructions the emulator may run for one packed
  executable, 1,000,000,000) and `--max-pe-idle-steps` (how long its stub may go
  without writing a new page, 64,000,000), also in exav-pe-emu
  (`exav_unpack::Limits::max_pe_stub_steps` and `max_pe_idle_steps`),
  `--max-bytecode-steps` (1,000,000,000 instructions for one bytecode
  signature's run; exav only), `--max-kdf-rounds` (4,194,304 PBKDF2 rounds of
  password derivation for the whole scan; 7z and RAR 3 count a sixteenth of
  their rounds, and AES ZIP derivations count too), `--max-page-links` (4,096
  links of one document for the phishing check), `--max-page-assets` (exav-grep
  and exav-qr; exav had it), and for `--qr` `--max-qr-frames` (64),
  `--max-qr-draw-ops` (2,000,000 shapes to a page), `--max-qr-pages` (32 pages
  to a file) and `--max-qr-grid-cells` (4,000,000 cells to a grid).
- exav-grep and exav-qr take the limits their walk applied with no flag:
  `--max-hole-bytes`, `--max-matcher-bytes` and `--max-pe-emulation-steps`, and
  in exav-qr `--max-members` and `--max-compression-ratio`. exav-unpack takes
  `--max-hole-bytes` (`EXAV_MAX_HOLE_BYTES`), as `@exav/unpack-wasm` takes
  `maxHoleBytes`. exav-qr takes `--passwords`, and exav-grep and exav-qr take
  `--passwords-from`, `EXAV_PASSWORDS` and `EXAV_PASSWORDS_FROM`.
- Inno Setup installers made with 6.4.2 to 7.1.0 are opened and their files
  scanned (they ended `PARTIAL`); one whose setup data is encrypted (6.5's
  `Encryption=full`) is reported password protected.
- JPEG, TIFF and camera RAW files are containers: the Exif thumbnail, the
  multi-picture index and the pictures stored inside or after a JPEG, the
  pages, sub-images and previews of a TIFF and every preview of a RAW file are
  members, so signatures, YARA, image hashes and `--qr` reach them. They are
  not opened under `--clamav-compat`.
- `--qr`, `exav-qr` and `exav-grep --qr` read every frame of a GIF, an animated
  PNG or WebP and every entry of an ICO or CUR file, up to `--max-qr-frames`
  (a file with more is `PARTIAL`; they read only the first frame and the
  largest icon before), codes drawn light on a dark ground, and, in a build with
  the PDF text reader (`visible-text-pdf`; `text-pdf` for exav-grep and
  exav-qr), the codes the pages of a PDF draw (`exav_unpack::text::extract_drawn`
  gives each page's `Scene`). What they do not examine makes the scan `PARTIAL` and
  `exav-qr` exit 3: a PDF that does not open with the empty password, a soft
  mask or a shading over what may be a code, a layer hidden by default, Type 3
  glyphs or tiling patterns nested more than 16 deep, an inline picture that
  does not decode (in a build without the PDF text reader, any inline picture),
  and the frames of a JPEG XL animation and the pages of a JBIG2 file after the
  first.
- `--detect phishing` judges a PDF's links by the text under them (the page
  text under a URI link's rectangle; `visible-text-pdf`, and `exav-grep --text`
  with `text-pdf`). The PDF text reader reads a PDF encrypted with an empty
  user or owner password. The speaker notes of PPT, ODP and flat ODP
  presentations are in their text view after their slide, a DXF drawing's
  hyperlinks (`PE_URL` extended data) in its text view and the phishing check,
  and an XDP in UTF-16 is typed XDP and its embedded PDF read.
- `exav-unpack` lists and extracts a mail's parts, and exav-grep searches them
  with the attachments decoded (both took a mail for text). exav-grep also
  searches the lines of a message that no part holds (its header block, the
  headers of each part, the delimiters) as a part of their own,
  `mail.eml!headers`, and `mail.eml!email-part-1/headers` for an attached
  message; `exav-grep --qr` reads a mail's pictures. `Budget::set_unheld_lines`
  makes the readers hand those lines over (`MemberMeta::unheld_lines`).
- Daemon: `--listen` names several addresses of one protocol (a Unix socket and
  a TCP port for clamd, two ICAP ports with their own `?service=` and options)
  and refuses the same socket given twice. `--listen-health http://host:port`
  serves `GET /healthz` and a Prometheus `GET /metrics` with the counters of
  `STATS`, and takes several addresses.
- A partition table inside a partition too large to hold is walked in place,
  and a streamOptimized VMDK is read through its grain tables.
- Viewer, models: glTF materials and textures (base colour, emissive, normal,
  occlusion and metallic-roughness maps, texture coordinates and
  `KHR_texture_transform`, alpha modes, `KHR_materials_unlit`, the colour of
  `KHR_materials_pbrSpecularGlossiness`, `KHR_node_visibility`, skinned meshes
  placed by their joints); OBJ materials (`Kd`, `map_Kd`, `d` or `Tr`, from the
  `.mtl` files and images among the files around the model); 3MF models
  (`threemf()` from `@exav/viewer/model`, also inside a ZIP: build, transforms,
  components, materials, colour groups, textures and the production extension,
  with what is left out counted, and a WebAssembly module of its own); PLY files
  without faces, drawn as points up to `maxPoints` (20,000,000). New options on
  the model plugins and in `options.model` of the sandboxed viewer, `0` for
  none: `maxBufferBytes` (the most bytes the buffer files of a `.gltf` may come
  to, 1 GiB; it was fixed), `maxTextureBytes` (256 MiB of decoded pixels),
  `maxTextureSize` (8,192 pixels a side; a larger texture is scaled down) and
  `maxTextures` (512); each ends in a warning, with the model drawn.
  exav-render has the readers: `threemf`, `gltf::read_with_limits`,
  `obj::read_with`, `ply::read_with`, `Scene::materials` and `images`,
  `TextureLimits`.
- Viewer, a Part panel and the `info` controller for STL, OBJ, PLY, glTF and
  3MF give size, surface, volume of a closed solid, pieces, and open, shared or
  flipped edges (millimetres for STL, metres for glTF, the file's own unit for
  3MF, none for OBJ and PLY), after the model is shown (`info.figures` is 0
  while they are made, 1, or -1 when they could not be). A tapped IFC element
  shows its GlobalId, type, materials, property sets and quantities in the side
  panel (`Selection.details`; `ifc({ maxPropertyBytes })`, 256 KiB, bounds what
  the file may say of one element; `exav_render::ifc::open` and `Props`).
- Viewer, controls: the model, IFC and DWG/DXF canvases take the keyboard focus,
  with a focus ring and an accessible name (arrows turn a model or move a
  drawing, `+`, `-` and `0` zoom and reset). `ViewerDialog`'s `arrows`
  (`"canvas"`, the default, or `"dialog"`), `arrowKeys` (`"vertical"` leaves Left
  and Right to the page), `wheel` (`"zoom"`, the default, `"pan"` or `"page"`;
  also on `image()`) and `keyboard: false`, on the plugins and in
  `sandbox.options`, choose who gets which keys. DWG and DXF drawings have a find
  box (`controllers.find`, `maxFindHits`, 10,000).
- Viewer: Apple Pages 5 and later open (`pages()` from `@exav/viewer/office`);
  a camera RAW file whose embedded preview is a thumbnail (under 1,024 pixels)
  or missing is developed from its sensor data at half size
  (`exav_render::image::raw::develop`, within `maxDecodeBytes`); a Markdown
  `mailto:` link opens the mail program (`confirmLink` is given it);
  `text({ kinds, extensions })` chooses the kinds of text that open;
  `converter` takes one word for every format or one for each (`{ doc: "exav",
  odt: "external" }`), and a file one converter cannot read goes on to the
  other; `errorKey(code)` from `@exav/viewer` and `@exav/viewer/react` gives an
  error's message key.
- Sandboxed viewer: a host page whose Content-Security-Policy refuses the frame
  fails the session at once, naming the origin to add, where it waited for
  `startTimeoutMs`; the host pings the frame and fails the session when a ping
  stays unanswered for `frameTimeoutMs` (30,000 ms, `0` for none);
  `maxMessageBytes` (32 MiB), `maxMessageItems` (250,000),
  `maxMessagesPerSecond` (2,000) and `maxItemsPerSecond` (500,000) bound what the
  frame sends, and `maxTextChars`, `maxPathChars`, `maxUrlChars`, `maxListItems`,
  `maxHighlights` and `maxWarnings` bound each field (`0` turns one off).
- Released files hold no path of the machine that built them (the 0.0.3 npm
  packages named a home directory): the checkout and the cargo and rustup homes
  are mapped to `/exav`, `/cargo` and `/rustup`, and
  `scripts/check-build-paths.py` refuses a crate, binary, archive, npm tarball
  or chart that holds one. The npm packages are published from the tarballs the
  release workflow builds (`@exav/viewer` added).
- exav.org/project/stats/ gives the figures of each release. exav.org/formats/
  says for each of the 130 formats where its detection looks and how, and links
  its specification, or the best public description of it, for 100 of them.

### Changed

- **The workers are the kernel's first choice when memory runs out**, so the
  supervisor, the ICAP front and the updater outlive the OOM killer. The
  systemd unit sets `OOMPolicy=continue`, which keeps the service up when one
  worker is killed.
- **ICAP scans run in the worker pool, with its limits.** `icap://` alone
  starts the pool (`--max-scan-secs`, which was refused for it, and
  `--max-process-bytes` apply to every scan), and next to a `clamd://` address
  ICAP shares its workers. A scan stopped at its time limit is
  `LIMITS-EXCEEDED`; the upload of an object is not part of that time. A
  request that finds every worker busy waits up to `?queue-secs=` (30 s), and a
  connection past `?max-connections=`, which was closed without a word, is
  answered `503`; both are counted in `STATS` and `/metrics`.
- **`--max-regex-steps` counts per MiB of the object**, as `--max-matcher-steps`
  does: 2,000,000 by default, at least 100 million (an object under 50 MiB
  counts as 50 MiB), so a large PDF is no longer `LIMITS-EXCEEDED` for its size
  alone. A number set for 0.0.3 now means per MiB.
- **The start log says when the workers pass the memory.** With many CPUs and
  little memory, the 256 MiB minimum per worker plus the database can pass the
  host's or container's memory: the line on the per-job memory now says when
  the minimum applies, and another says the pool is too big, naming
  `--workers` and a CPU limit.
- **Signature updates are checked every 2 hours.** `--update-interval-secs`
  defaulted to 24 hours; the 300 s default with `--db-url` and the 60 s floor
  are unchanged. A `403` or `429` answer to the validator check ends the check
  instead of being followed by a download request.
- **The image and the chart probe a health listener.** The image sets
  `EXAV_LISTEN_HEALTH=clamd://127.0.0.1:3311` and the chart `probes.healthListen`
  to the same, so `exav --ping` answers while every worker is busy and a loaded
  container or pod is no longer marked unhealthy.
- **Large files.** A compressed member past `--max-object-bytes` that no spill
  file takes (`--spill-dir off`, or past `--max-spill-bytes` or
  `--max-total-spill-bytes`) is scanned whole, where only its first
  `--max-object-bytes` were: its container is read a second time and a read
  that goes back decodes the member again, with at most two decoders alive; what
  is decoded again counts toward `--max-matcher-bytes`. RAR has one reader, which
  reads archives with encrypted members or headers and RAR5 file copies and hard
  links in place at any size. NSIS, AutoIt and UPX data, a PE packer's stub, an
  encrypted Office package and email are read where they lie or as they are in
  memory, and a mailbox message by message, whatever the size. A decrypted OOXML
  package is marked encrypted, as a decrypted legacy stream is, for
  `--alert-encrypted` and `.cdb` `IsEncrypted`, and a message nested past
  `--max-unpack-depth` alerts `Heuristics.Limits.Exceeded.MaxRecursion` under
  `--alert-exceeds-max`.
- **Limits fixed inside readers follow the settings**, and a reached one names
  its flag and ends the scan `LIMITS-EXCEEDED` unless something is found: the
  xar table of contents, the xz index, a DMG run, SquashFS and EROFS listings,
  an rpm header, an Office metafile, the ZIP encryption probe and
  omitted-member search and the runs of an NTFS or ext file follow
  `--max-object-bytes` (most were 16 to 64 MiB); the entries of an ARC, ZOO,
  InstallShield or WIM follow `--max-members`; the virtual disk and DMG caches
  follow `--object-cache-bytes`; a bytecode run's extraction buffer follows
  `--max-bytecode-memory-bytes`; the office converters the scan runs for text,
  and the emulator's memory, follow `--max-object-bytes`; the normalised script
  view is cut at a quarter of it (64 MiB at the default, it was 32 MiB), and
  `--qr` decodes an image up to it (it stopped at 512 MiB whatever the setting;
  image hashes keep ClamAV's 512 MiB). A DMG's
  decoded runs, and what an archive reader decodes and does not hand over (a
  cabinet's gap before a file, the rest of an email part, an NSIS stream that is
  not taken, the encoded header of a 7z), count toward `--max-matcher-bytes` as
  it is decoded, so an archive of thousands of small files reaches the limit
  sooner. The LZMA dictionary of 7z, ZIP method 14, NSIS, SWF, EGG, Inno, lzip,
  `.lzma` files, EROFS and SquashFS may always reach 64 MiB, and more up to
  `--max-object-bytes`; the xz dictionary keeps its own 64 MiB, and one over it
  inside a ZIP, xar, disk image or SquashFS is `LIMITS-EXCEEDED`. An lzip, `.lzma`
  or EROFS stream that declares more than that and decodes past it is
  `LIMITS-EXCEEDED`, naming `--max-object-bytes` (lzip allowed what a member
  declared up to 512 MiB, `.lzma` and SquashFS 128 MiB, EROFS no more than the
  object limit); one that ends within it is read whatever it declares, so a
  SquashFS block that declares 128 MiB or more and makes a few KiB is read.
- **Memory bounds that were constants follow `--max-object-bytes`**: the
  backtracking stack of a PCRE subsignature, the sets of positions the
  body-signature verifier can still reach, a bytecode function's frame and
  what a bytecode program fills in one go, the room a document's text has
  beyond four times its size, a picture of a PDF read for its text, and in a
  drawing the entities (8,000,000 at most before, whatever the setting), the
  items of one entity, one string and the warnings kept have their old values
  at its default and grow and shrink in proportion to it; `off` lifts them.
  The phishing allow-list lookups of one document follow `--max-page-links`.
  A reason names the flag and the value reached. Nesting bounds (a bytecode program's call depth, links nested one
  inside another, tables, shapes and runs of an older Word document) stay
  fixed.
- A bzip2 file of several streams (what `pbzip2` writes) is decoded once: each
  stream says where it ends and the next starts there, where the streams were
  decoded first to be told apart, which no limit counted. The streams after a
  damaged one are read, and a stream that is not read to its end is reported.
  A bzip2 file no longer takes memory in proportion to its size as it is
  decoded (the decoder kept every compressed byte it had read).
- **A scan that stops short says why**, where it said "scan budget exhausted,
  signature search incomplete" or that a bound of the reader had cut the text:
  a limit names its flag, a fixed bound says what it is, and the rest say what
  happened. A YARA search that cannot finish ends the scan `LIMITS-EXCEEDED`
  unless a rule matched, and names the rule and pattern or module (`YARA rule R:
  pattern $a has more than 1,000,000 matches`, `YARA module pe: the object is
  past --max-object-bytes`); a YARA rule that does not parse says where (`parse
  error at line L, column C: <message>`). A scan that stops before trying every
  password on a RAR, 7z, AES ZIP or encrypted disk image member ends
  `LIMITS-EXCEEDED` naming `--max-kdf-rounds` unless something is found (it was
  `PASSWORD-PROTECTED`, and a disk image said "wrong password");
  `--alert-encrypted` still names the member. Links past `--max-page-links` end
  the scan `LIMITS-EXCEEDED`, naming it.
- **ZIP, PE, ELF, HMAC and PBKDF2 are read by exav's own code.** ZIP archives
  (the central directory, the members it omits, ZipCrypto, WinZip AES) and the
  office packages are read, and the converters' packages written, without the
  `zip` crate: a ZIP whose end record points elsewhere than its directory is
  scanned with the end record's bytes as the file holds them, and a member the
  directory names whose local header is not where it says is `UNSCANNABLE`. The
  PKZIP 1.x methods (Shrink, Reduce, Implode) are decoded as they are read,
  whatever the size. PE files are read by one reader, `exav_pe_emu::pe` (no
  dependencies, no `unsafe`; exav-pe-emu builds it without the emulator, behind
  the default `emu` feature), shared by the scanner, YARA's `pe` and `dotnet`
  modules, Authenticode, the icon hash, the unpackers and the emulator, and
  headers and sections are placed as clamscan and yara-x place them. ELF
  headers, an image's layout and end and YARA's `elf` module read through
  `exav_unpack::elf`, on the `elf` crate. HMAC and PBKDF2 (AES ZIP, RAR5,
  encrypted disk images) are checked against the vectors of RFCs 2202, 4231,
  6070 and 7914. The scanner and the Office converters share the readers
  `officeart`, `ppt`, `fib`, `xml`, `charset` and `raw` of exav-unpack, and a
  converter reads XML as the scanner's text view does.
- **YARA's `pe`, `elf` and `dotnet` modules give yara-x's values**, compared
  with yara-x on damaged, crafted and intact files. `elf` takes dynamic symbols
  from the `SHT_DYNSYM` section, defines `osabi`, symbol `visibility` and all
  its constants, and keeps the rest of the module defined when a table is
  missing or damaged. `dotnet` reads damaged assemblies as yara-x 1.25 does, and
  `dotnet.field_offsets` and `dotnet.resources[].offset` are file offsets.
  `pe.sections[].full_name` is the long name the COFF string table holds,
  `pe.sections[].name` and `pe.section_index()` keep a NUL inside a name (they
  cut the name there), and an
  import or export table that neither yara-x nor the Windows loader can read
  gives what yara-x gives and the scan goes on (it was `UNSCANNABLE`). `.len()`
  on a module array, `elf.import_md5()` and `elf.telfhash()` compile and give
  yara-x's values, and the 82 constants of yara-x 1.25 that `pe` lacked and the
  11 `SHF_*` of `elf` are defined: a rule that named one did not compile.
- **Packers.** Petite, FSG and NsPack files are unpacked by running their stubs,
  as other packers are, and the emulator follows Exe32pack and PECompact to
  their program, resolves imports by ordinal from every system DLL, runs
  exception handlers as Windows does, and writes an import table into the PEs it
  dumps, so rules on imports reach them. A packed program linked with
  page-aligned sections (Yoda's Crypter) is sent to the emulator, and one packed
  twice is unpacked layer by layer. A stub that runs out of its budget ends the scan
  `LIMITS-EXCEEDED` unless something is found, and what it rebuilt is still
  scanned; so does one stopped by the idle window, unless it had written every
  page of the sections it was filling. A build without the `pe-emu` feature
  reports these files `UNSCANNABLE`, and the reason of a VMProtect, Themida or
  Enigma executable says that the functions it virtualizes cannot be recovered
  and that the rest of the image was not unpacked.
- A ZIP, RAR or CHM signature inside an executable makes it a self-extractor only
  when the header after it checks out, as for 7z, CAB and ARJ; a CHM after an
  executable's image is opened, and the archive after an ELF's last segment or
  section, the `CABINET` resource of IExpress and the `SCRIPT` resource of
  AutoIt are found wherever the file puts them. A UPX-packed DOS program is
  reported `UNSCANNABLE`, where it was scanned as a plain file. Script Encoder
  scripts (`#@~^`) are decoded wherever they lie in any text, whatever
  `--decode` says.
- `exav-unpack -r` and exav-grep tell a member decoded as it is read and longer
  than `--max-object-bytes` by its end once it was read to its end: a container
  is decoded again and opened. `exav_unpack::extract`, and `extract` and
  `extractAll` of `@exav/unpack-wasm`, list a member over `--max-object-bytes`
  as unsupported, with no bytes and the reason, and go on, where they ended at
  it.
- Word 2003 XML tracked changes are shown as DOC's are (the deleted text struck
  through and the inserted text underlined, in dark red; the deleted text was
  left out), in the document's text for the scan too.
- Daemon: the `daemon listening on` and `health listener on` lines name the
  address bound (a listener given port 0 says the port it got), and the scan
  totals of `--metrics-secs` are written once for the whole daemon (a pool with
  clamd addresses only wrote none, and one with two ICAP addresses wrote them
  twice).
- Viewer: the STL, OBJ, PLY and glTF viewer draws only when something changed,
  as the IFC one did; IFC elements the file gives no colour are drawn in their
  class's colour; the text view and a Markdown link's target hide the
  left-to-right, right-to-left and Arabic letter marks (U+200E, U+200F,
  U+061C), as names already did.
- The image hash of `fuzzy_img#` signatures is faster, with the same hashes: a
  scan of a JPEG photo takes about a third less time, and of a screenshot PNG
  about two thirds less.
- Dependencies: hayro 0.9 for PDF text, with hayro-jpeg2000 0.5, hayro-jbig2 0.4
  and hayro-ccitt 0.5 (the viewer shows more of a damaged JPEG 2000 or JBIG2
  file, a JBIG2 file of several pages shows its first page, and text drawn in
  the clipping mode is part of a PDF's text); `yara-x-parser` 1.25.0, which
  refuses a YARA condition that nests operators about 100 deep, as yara-x 1.25
  does; `serde_json` 1.0.157; the viewer's `terser` 5.51.4 (an advisory).
  `base64` is built without its SIMD engines and `delharc` without its
  `assert_unchecked` hints (LHA decodes 5 to 15 percent slower).
- HTTPS (the `http` features and `exav-update`) stays on `ring` with ureq 3.6
  and later, which would take aws-lc-rs: no aws-lc in the build.

### Fixed

- **A ZIP magic met by chance no longer makes a large file `PARTIAL`.** Random
  data holds `PK\x03\x04` once in 4 GiB, so many large videos have one: when
  the rest of the file past it was over `--max-object-bytes`, the file was
  reported `LIMITS-EXCEEDED`, after about four more reads of it than a file
  without the magic takes. A magic with no directory and no local header after
  it to make it an archive is now passed over. Reported, and first fixed, by
  Adrian Galilea (#11, #13).
- **A scan that kills its process no longer drops every ICAP connection.** A
  worker killed or out of memory during an ICAP scan answers that request with
  the block page and leaves its connection open; before, the process that held
  all of them was the one killed (40 objects of 100 MB at once in a 4 GB
  container).
- **A `SIGHUP` or `SIGUSR2` sent while the daemon was starting could end it.**
  A log rotation during a restart could; both are handled from the start now.
- **Part of a file not read is said, not `OK`.** Now reported, with the reason,
  where the scan said nothing or read it as damage: an older Word document
  nested more than 64 levels deep and a drawing that reached a limit after its
  first thousand warnings (`LIMITS-EXCEEDED`); a PDF value nested deeper than
  the parser reads (`UNSCANNABLE`, naming the object); a xar table of contents,
  the entries of a WIM (past 200,000, now `--max-members`), a document's links
  past `--max-page-links`, an rpm header, a SquashFS listing, the runs of an ext
  file, an xz dictionary, an EROFS cluster and a 7z PPMd input past their
  limits; a base64 archive or program in a text, and a `data:` URI, element body
  or encoded script in a page, larger than `--max-object-bytes`; a packed
  program whose stub does not fit the emulator's memory.
- **Read as the program that opens it.** A PDF is encrypted when the trailer its
  last `startxref` names says so, an encrypted PDF 1.5 with object streams is no
  longer `PARTIAL`, and PDF objects, numbers and streams follow pdf.js. A PDF
  whose encryption dictionary a damaged object hides from the walk over its
  objects is decrypted, as pdf.js decrypts it, and read as a plain file too
  when only a walk by the object headers finds that dictionary; reading the
  trailers of a damaged PDF no longer takes time quadratic in its size. A 7z
  with no sub-streams info is read as 7-Zip reads it, and with an encrypted
  header and several passwords the one whose header has the CRC the archive
  gives it is taken. A RAR set whose last volume is cut short or missing is read
  as far as its volumes go, a RAR5 header over 2 MiB, the format's maximum, is
  damaged, and a member cut by the end of its archive gives every byte its
  present input decodes to; an LZMA stream cut short does the same in lzip, EGG,
  NSIS, Inno, EROFS, squashfs, SWF and UPX. A ZIP member the directory leaves
  out is found wherever it lies. A file whose header is `{\rt`, which clamscan
  types as RTF, has its embedded objects extracted. An XDP whose PDF chunk is in
  a CDATA section or has a comment is read as XML (it was `UNSCANNABLE`), and a
  compiled terminfo entry is no longer taken for a truncated ARC archive. The
  normalised script of a page's `script` elements is written as clamscan writes
  it, so that signatures written on clamscan's view match.
- **Packed executables.** A UPX-packed PE is no longer read as a self-extractor
  because two bytes of its compressed data look like an archive header, and the
  same holds for every runtime packer: the image is unpacked, and an archive
  after it is read as well. UPX's LZMA method on Windows programs (32 and
  64-bit), a UPX PE with data appended and a UPX-packed Linux AArch64 program
  are unpacked in full, equal to what `upx -d` writes. A self-extractor whose
  stub is packed with UPX is read as UPX as well as an archive, and a stub that
  does not unpack makes the scan `PARTIAL`, naming it. Delphi programs are no
  longer taken for packed, and under `--detect packed` a packer whose stub an
  emulation budget cut before it recovered anything is reported
  (`Heuristics.Packed.<name>`).
- **What follows an archive is scanned.** What follows the end of an archive
  (ZIP, 7z, RAR, CAB) or of an installer's data (NSIS, AutoIt, Inno Setup,
  InstallShield) inside a self-extractor or a packed program is carved, as what
  follows an executable's image is, and an archive carved out of a file ends at
  its own end record (of ZIPs stored one after another, each held the members of
  those after it).
- **Verdicts.** An archive whose walk stopped at a limit or at damage after an
  encrypted member is `PASSWORD-PROTECTED`, as when the walk completes, and a
  limit reported as found (`--partial-as limits-exceeded=found`) wins over
  password protection and a stop at damage. `ScanOptions::structured_cc_count`
  or `structured_ssn_count` at `Some(0)` made every text a detection: 0 is 1, as
  in clamscan. SpreadsheetML and flat OpenDocument files are typed as what they
  are, and an OpenDocument spreadsheet with no table is an empty workbook, not
  damage. A PCRE signature with a nested repeat around a group that a
  backreference or a conditional reads (`^(?:(\d+)+,)\1$`) matched wrongly.
- **YARA modules as yara-x 1.25 gives them.** A crafted ELF made `elf` build
  every symbol and dynamic entry it held and names as long as the file: they
  stop at 200,000 symbols of a table, 10,000 entries, 1,024 bytes of a section's
  name, 4,096 of a symbol's and 32 MiB of names in all (a scan that reaches one
  is `LIMITS-EXCEEDED`), and what is not UTF-8 in a name is U+FFFD.
  `pe.sections[].full_name` stops at 1,024 bytes, `dotnet.guids` at 16 GUIDs
  and a `dotnet` table at 15,000 rows; a scan that reaches one of these, or
  the 16,384 imports `pe` lists, is `LIMITS-EXCEEDED` too.
- **Time and memory.** An MTEXT paragraph of several runs (DWG, DXF) and a
  Numbers table's merges took time that grew with the square of their size
  (160,000 words: 1.4 s, now 54 ms). So did Office files with very many
  footnotes (Word 2003 XML), hyperlinks, pictures, headers and footers, Word 6
  autonumbers, DOC sections or floating shapes, PowerPoint text runs, ODS data
  validations, ODT section breaks, sheet column styles and drawing positions,
  Excel hyperlink tooltips, conditional formats or sheet names, Visio master
  shapes, and the conditional comments of Word and Excel web pages: each is now
  found through an index. An ODT master page is read once, and the sections
  that use it share the notes, bookmarks and list numbers its headers and
  footers make (one footnote where there was one for each section). An object
  past `--max-object-bytes` is searched for the literals of signatures with an
  unbounded gap, the patterns of YARA rules and the normalised views of text,
  HTML and scripts in the one read that sweeps it, where each had a read of its
  own (a 64 MiB file scanned with the ClamAV database through an 8 MiB object
  cache read 62 GiB in 17 s, and reads 136 MiB in 1.9 s now); a PE past the
  limit is read once, not in turn for the engine, the icons and YARA's modules;
  a body an HTTP server sends whole is scanned where the transfer put it (a
  200 MiB body peaked at 409 MiB, 209 MiB now).
- **The daemon.** A FIFO, socket or device named as the path answers `Not
  supported file type ERROR` as clamd does (it answered `OK`). `CONTSCAN`,
  `MULTISCAN`, `ALLMATCHSCAN` and `SCAN` of a directory write each file's line as
  it is done, so `--max-scan-secs` no longer loses them, and `ALLMATCHSCAN` lists
  every signature an archive matches on each part's lines, as `--all-matches`
  does. The path of those commands is bytes on Unix, as in clamd: a file whose
  name is not UTF-8 is scanned and named by its bytes in every reply and `--log`
  line, and `--connect` sends and prints bytes too. `FILDES` scans the one
  descriptor that came with it (two or more are answered `No file descriptor
  received. ERROR`, and one sent with no command, with another command or after
  a finished `FILDES` is a `PROTOCOL ERROR`, as in clamd). A panic while
  scanning a streamed file answers `ERROR` and the connection goes on, and reads
  `scan failed (internal error)` in the clamd listener, ICAP and the command
  line. A pool worker out of descriptors or memory waits and accepts again, and
  a socket named both in `--listen` and in `--listen-health` is refused. The
  command line sending a split archive to the daemon (`EXINSTREAM MULTI`) parsed
  its reply with `serde_json` 1.0.154, where a deeply nested reply could
  overflow the stack (RUSTSEC-2026-0650): it uses 1.0.157.
- **A ZIP member marked encrypted is reported** (`PASSWORD-PROTECTED`) unless a
  password opens it; stored bytes that match its CRC are scanned too. So is the
  output of a password of yours that gives the wrong CRC. A member whose method
  is not decoded after decryption is no longer `OK`, the CRC test of a flagged
  member is held to `--max-object-bytes`, and a member whose date is not a real
  one opens with its password.
- **Mail: a `Content-Transfer-Encoding` with more than the token** (`base64;`,
  quotes, a comment), and two headers that disagree, are decoded.
- **`exav --connect`** works against clamd by path and with `--send-as fd`, and
  a reply it does not know, or one cut short, is an error (exit 2). A run that
  `--max-scan-secs` cuts short under `--clamav-compat` exits 2, not 0, unless
  `--partial-as` is given.
- **`FILDES` on macOS**: several descriptors in one message are all closed, and
  a command sent right after a descriptor is answered.
- **Notices.** The Docker image holds `LICENSE` and `NOTICE`, and the release
  carries both beside the WASI module.
- **QR codes, exav-unpack and file names.** The check that decides whether an
  object is read for codes asks the decoder's dispatch, so camera RAW files with
  a signature of their own (CR3, CRW, RAF, ORF, RW2, X3F, MRW), BigTIFF, cursor
  and Targa files are read. The QR reader had panics that an image could reach,
  which a build with `panic = "abort"` does not contain: each now gives no code.
  The bzip2 decoder no longer panics on a read into an empty buffer.
  `exav-unpack -x` wrote a tar hard link as an empty file: it is a hard link to
  its target's file (`MemberMeta::hard_link`). A file name that is not UTF-8 on
  the command line made exav, exav-unpack, exav-pe-emu, exav-imagehash and
  exav-wasm panic at start: the name is opened as given, and `--spill-dir` and
  `EXAV_SPILL_DIR` take such a directory name in exav, exav-grep, exav-qr and
  exav-unpack (any other `EXAV_*` variable of exav-unpack that is not UTF-8 is an
  error).
- **The viewer.** A file read from an address whose server compresses its
  answers (GitHub Pages does) could reach its engine cut or garbled: range
  requests stay out of the browser's cache, and a compressed answer to one is
  not taken as the bytes asked for. With pdf.js 6.5, inside the peer range,
  every CCITT, JBIG2 and JPEG 2000 image of a PDF was dropped. A ZIP of 5,001 to
  20,000 members passed the detection and was refused by the archive view; CCITT
  Group 3 fax TIFF files open; the CAD view and the pictures of a drawing were
  blank in WebKit's Linux build; a Word document's pages are drawn one at a
  time. A PowerPoint 95 file whose character runs count past 4 billion
  characters stopped the viewer's converter.
- **The sandboxed frame.** One name past its limit dropped every control of the
  message: the frame cuts its names to fit. An address longer than the frame
  takes (2,048 characters) ended in an error: the host reads the file instead. A
  refused `open` or `replace` is answered, a second `ready` is ignored, the host
  no longer needs `AbortSignal.any` (Safari 17.4), closes every picture and port
  a message did not ask for, and ends the session with `HANDLER_FAILED` when
  handling a message throws.
- **The image hash of a very wide image took memory far past its decode.** The
  resize now counts against `--max-object-bytes` with the decoded pixels, and
  past it the scan is `LIMITS-EXCEEDED`. An image is now hashed up to twice
  `--max-object-bytes` of pixels (512 MiB at the default, as ClamAV), so a
  24 MP photo is hashed in a 2 GB container.

## [0.0.3] - 2026-11-18

Many more formats and installers read, in place and in bounded memory at any
size; QR codes and a visible-text layer; a much larger viewer; and review
rounds that closed the cases where exav read a file differently from the
program that opens it. Fuzz targets went from 26 to 50, and a sweep reads
every fixture again with each length or count it declares set to an extreme.

### Highlights

- **More formats, read where they lie.** Virtual disks (VHD, VHDX, QCOW2,
  VMDK), filesystems (exFAT, SquashFS, cramfs, romfs, EROFS, HFS+, APFS, with
  ext, FAT and NTFS), 7z, WIM, xar and tar are read from a seekable source
  without holding them. The registry lists 126 formats.
- **Installers opened**: Inno Setup 5.1.5 to 6.4.0, InstallShield cabinets
  and setup executables (2009 to 2011, 2015 and later), AppleSingle and
  AppleDouble, CryptFF.
- **Large files in bounded memory.** RAR archives of any size are decoded as
  they are read, stored members are scanned where they lie, and a large PE is
  parsed from its image. A file past `--max-object-bytes` inside a container
  is scanned in full; it was refused or `LIMITS-EXCEEDED`.
- **What a reader sees.** Markdown, HTML, Office, OpenDocument, AutoCAD and
  IFC files are also scanned as their visible text, with their links, for
  `Target:0` and `Target:7` signatures and `--detect phishing`
  (`visible-text`, on by default, off under `--clamav-compat`). PDF and
  legacy Office text are opt-in (`visible-text-pdf`, `visible-text-office`).
  `exav-grep --text` searches it.
- **QR codes** (`--qr`, off by default): the codes in images, documents and
  archives are matched as text and their links checked by
  `--detect phishing`. `exav-qr` prints them.
- **Read as the program that opens it.** ZIP, PDF, mail, PE, Office packages
  and a dozen other formats were read differently by exav in some cases; they
  now agree, and more of what exav cannot read is reported instead of
  answered `OK`.
- **Office documents converted in safe Rust** (`exav-render`, opt-in
  features `office-sheets`, `office-slides`, `office-docs`, `office`):
  legacy, OpenDocument and Apple spreadsheets, presentations, documents and
  drawings (ODG, Visio) to XLSX, PPTX and DOCX, which the viewer shows. Each
  file is bounded in input, memory and decompressed size, and one that cannot
  be converted is reported with its reason.
- **Smaller, faster binaries**: exav 25.2 MB to 16.7 MB, a corpus scan about
  8% faster. `cargo install` builds with the release profile (about 3 GiB of
  memory at its peak); `--profile fast-build` is the shorter build.
- **The viewer** opens many more files (camera RAW, JPEG XL, SVG, text,
  Markdown, JSON and XML, 3D models, older Office, more archives), tells a
  file by its bytes with exav's own detection, draws the pages of documents,
  drawings and models as pictures to export or print, can be driven by the
  host's own UI, and speaks German, Spanish and Dutch.

### Breaking changes

- Rust 1.95 or later (it was 1.92); every crate is edition 2024.
- Refused now: a `.cvd` whose header md5 does not match or that is cut short,
  a source with no end (`exav /dev/zero`, it was `OK`), a YARA rule nested
  more than 10 parentheses deep, and an HTTP answer whose
  `Content-Range` is not the one asked for.
- A one-shot scan that `--max-scan-secs` ends keeps the exit status of what it
  found (`1`, then `2`), else follows `--partial-as`; it was always `3`.
- One memory setting: `ScanOptions::deep_analysis_max` is removed, and the
  largest object held is `--max-object-bytes` (`limits.max_buffer_bytes`).
  `--clamav-compat` uses the default 256 MiB (it held 400 MiB). The block
  cache is 32 MiB in 1 MiB blocks (8 MiB in 64 KiB).
- **Import hashes**: an `.imp` signature's size is the length of the string
  hashed, as `clamscan --debug` prints it, and `imphash:` lines use pefile's
  hash. A signature written the old way stops matching. Saved databases are
  format 5: rebuild one made by 0.0.2.
- The seven `--icap-*` flags are options of the ICAP address now
  (`?idle-secs=`, `?max-requests=`, `?max-header-bytes=`, `?preview-bytes=`,
  `?transfer-preview=`, `?options-ttl-secs=`, `?infection-header=`); the old
  flags stop the run with a message.
- Libraries: exav-unpack reads ext, FAT, HFS+ and APFS itself (member names no
  longer begin with `/`); exav-render's office features depend on
  exav-unpack, whose `ole` feature no longer pulls `cfb`. exav-unpack's
  `Prescan` and `detect_prescanned` are removed: detection no longer searches
  a whole object, so it has no search to share with a caller's read.
- Viewer: CSS prefix `exav-viewer-` (it was `exv-`), frame protocol 7 (it
  was 3), `controllers.viewport` computed only while used. `Detector.sniff`
  and `detectBytes` return promises; `SIGNATURES`, `sniff`,
  `FormatMatcher.signatures`, `confirmSniff` and `DetectionTable.signatures`
  are removed, and `archive()` and `@exav/unpack-wasm` take no
  `maxCompressionRatio`. It needs `@exav/unpack-wasm` 0.0.3 and `pdfjs-dist`
  6.4.299 or later.

### Added

- Limits, each with its `EXAV_*` variable and `off`: `--max-regex-steps` (a
  work budget for PCRE subsignatures and YARA regexps), `--max-matcher-steps`
  (body signatures with wildcards and gaps), `--max-compression-ratio` (also
  in exav-grep and exav-unpack), `--max-hole-bytes` (the holes of sparse
  files), `--max-carved-executables`, `--max-carved-archives`,
  `--max-base64-payloads`, `--max-base64-runs` and `--max-page-assets` (they
  were fixed), the `--max-qr-*` bounds, `--max-extracted-bytes` (back),
  `--max-bytecode-memory-bytes`, `--object-cache-bytes`,
  `--object-cache-block-bytes` and `--http-request-bytes`.
- Daemon: `--listen-health ADDR`, a listener that answers while the workers
  are busy, and a `STATS` that reports the whole pool. Each listener's
  address takes `?idle-secs=` (120 for clamd, 600 for ICAP; reads waited a
  fixed 60 seconds, writes forever), `?request-secs=` (600), `?session-secs=`
  and `?reply-secs=`.
- HTTP: `--http-timeout-secs`, `--http-max-redirects`,
  `--http-redirect-private`, `--http-spill`. A server that does not answer
  range requests has the object downloaded whole, up to `--max-input-bytes`.
- Scanning: `Target:3` and `Target:7` signatures match the scripts of an HTML
  page, as in clamscan; `EP` and section offsets resolve on ELF files, and
  section offsets on Mach-O, as clamscan resolves them (a signature anchored
  there never matched); an XLM macro's formulas are written as Excel shows
  them, with the defined names and text cells; a mail message inside a text
  or binary file is read,
  as ClamAV reads one; an ARJ archive inside another file is carved;
  `Heuristics.PDF.ObfuscatedNameObject` applies inside PDF object streams;
  `tlsh:` lines are matched against an installer's executable; `-v` shows
  `pe-imphash`.
- Split archives: RAR, ZIP and CAB volume sets are joined and scanned as one
  archive, in a directory, from one volume named alone (its siblings are found
  by name) and in the daemon (`EXINSTREAM MULTI`, `CONTSCAN`); a set with a
  volume missing is `UNSCANNABLE`, not clean. `@exav/unpack-wasm` has
  `volumeSet` and `joinSet`, and the viewer opens a part of a set with the
  rest of its folder.
- `exav-qr FILE...` (`cargo install exav-grep --features qr`) prints the QR
  codes in images and in what holds them.
- exav-unpack `-r` opens the archives inside an archive; exav-unpack and
  exav-grep take exav's cache and spill settings, read its `EXAV_*`
  variables and take `off` for no limit.
- Formats: RPM packages and `.lzma` files (`rpm`, `lzma`); the `ishieldcab`,
  `applesingle` and `ishieldmsi` features; LZFSE, LZVN and InstallShield Z
  in-tree; camera RAW, DDS, ICO and cursors, PLY, OBJ, glTF and more TIFF
  variants.
- Libraries: `exav_unpack::tree` (`Walker`, `Visitor`, `Typing`,
  `type_object`), the one walk of nested containers exav, exav-grep and
  `exav-unpack -r` share; `MemberMeta::reason_kind`,
  `Budget::set_rasters`. The readers the scanner and exav-render share are
  public in exav-unpack: `cfb`, `offcrypto`, `rtf`, `biff`, `charset`,
  `html` and `text`.
- Viewer: detection by exav in a worker (`sniffBytes`, `sniffTimeoutMs`,
  `FormatMismatch`); a ZIP's directory checked before it is opened
  (`maxExtractedBytes`, `maxMembers`, `maxCompressionRatio`),
  `maxArchiveEntries` and `maxEntities`; highlights on a PDF's pages and on a
  quote found in a text (`ViewerFile.highlights`, `focusHighlight`,
  `goToHighlight`); `linkQuietMs`; pictures of pages
  (`controllers.pictures`, `printPictures`); the files around a file
  (`tree`), where a drawing's external references and a glTF's buffers are
  found; the frame's `theme`, `keys` and `restyle()`; a sandboxed frame
  published for some formats only, with the files of their engines alone
  (`formats`, `--format`); an external converter hook; 233 freely licensed
  example files for the demo.
- exav.org/formats/: every format in one table, with what the scanner, the
  extractor and the viewer do with it, and the extractor's module and crates
  for it. `scripts/bench-speed.sh` compares speed with `clamscan`.

### Changed

- **Limits leave a part out and go on.** A member that decodes past
  `--max-object-bytes` at more than the compression ratio is left out, the
  members after it are scanned, and the container is `LIMITS-EXCEEDED` unless
  something is found. The ratio was asked of every member past 4 MiB.
- A member left out for its size is `LIMITS-EXCEEDED`, not `UNSCANNABLE`; a
  file a reader cannot parse is `UNSCANNABLE`, not `LIMITS-EXCEEDED`; a panic
  in a member is reported there and the rest of its container is scanned.
- A large file, a spilled member and an HTTP input are read once for all the
  checks, where each needed a read of its own: 4.1x the size down to 1.45x
  with YARA rules, 211 HTTP requests down to 110, and an executable carved
  from such an object no longer costs a read of its own. An object already
  scanned clean in the same place is scanned once per scan.
- `--clamav-compat` opens only what clamscan 1.4.3 opens (ZOO, StuffIt, ACE,
  WIM, the filesystem images and others stay closed; DMG is opened).
- Files are typed as ClamAV types them: one that starts with a mail header is
  a message, before HTML; an ARJ archive is told by its main header; a
  Markdown file that is not UTF-8 is windows-1252.
- `--max-unpack-depth 0` opens no container, in every CLI (exav refused it;
  the others reported every archive unreadable).
- exav-grep walks as the scanner does (depth limit, members read where they
  lie, split files, appended ZIPs) and reads a file past `--max-object-bytes`
  where it lies (it reported it unreadable). exav-unpack's `--max-memory` and
  `--max-size` are `--max-object-bytes` and `--max-extracted-bytes`; the old
  names still work.
- Names in reasons and locations have control and bidirectional characters
  replaced by `_` and are cut at 200 characters, in every CLI.
- `--build-db` counts as unsupported a logical signature whose PCRE neither
  regex engine builds.
- A daemon setting given only by its `EXAV_*` variable to a run without that
  listener is ignored with a warning.
- The Docker image names its user (65532) and is built on Alpine 3.23; the
  compose example runs it read-only, with every capability dropped and
  `no-new-privileges`. A pre-release no longer moves the `latest` tag.
- YARA: `pe.number_of_exports` counts the exports by ordinal alone too, as
  yara-x does.
- The PE emulator runs a module's TLS callbacks before its entry point, as
  Windows does, and its system DLLs list their documented exports.
- Dependencies at their latest versions, except the image decoders pinned to
  libclamav 1.5.4's and `zip` below 9.1; ruzstd is 0.9.1, which bounds what
  a block decodes to (RUSTSEC-2026-0344). The `exav` binary builds 19 crates
  fewer, and the QR reader is rqrr 0.11.0 vendored as `exav-qr` with
  `forbid(unsafe_code)`.
  `fuzzy_img` JPEGs are decoded by zune-jpeg 0.5.15: the hashes differ from
  libclamav's 0.5.8 only for baseline JPEGs with a scan for each component,
  and for the damaged files 0.5.8 panicked on.
- Viewer: text, CSV, TSV and a ZIP's directory are read by exav's readers in
  a worker; a CSV or TSV past 250,000 fields or 64 MiB of memory is refused.

### Fixed

- **Read as the program that opens it.** ZIP, PDF and its object streams,
  mail (folded and long boundaries, attached messages, base64 parts), ISO and
  UDF, `ar`, `cpio`, bzip2, xz, CAB, NSIS, PowerPoint, NTFS, MBR logical
  partitions, 7z and ARJ are read as their own tools read them, where exav
  differed in some cases. A ZIP behind a PDF, a tar or a gzip is found by
  its end record, as `unzip` finds it, and an ISO or ext image that starts
  with an archive's magic is walked as the image too.
- **PE files are read as Windows, clamscan and libyara read them**: the YARA
  `pe` module gives libyara's values on all 952 PEs of a corpus (268
  differed), and an `.imp` signature from clamscan's import hash matches all
  853 PE32 files that have one (708 before).
- **An Office package is told by its ZIP directory, not its name**: a DOCX,
  XLSX or PPTX named `.zip` gets its text view and link checks, and its
  `Container:` type is OOXML, as clamscan types it.
- **A string a format is found by** (a PDF header, an XDP tag, the BinHex,
  AutoIt and Script Encoder markers) no longer takes the type of a file whose
  own header gives one. A text that names XDP's tags is no longer
  `UNSCANNABLE`, an XDP's character references are read, and an element
  whose name starts with `chunk` (`<chunk-id>`) is no longer read as a chunk.
- **Detection reads a file's start, its end and the places its structure
  names, never all of it.** A Script Encoder marker, an NSIS, AutoIt or
  self-extractor payload and a UPX header are looked for in the first 4 MiB,
  or after an executable's image where the program keeps them. A large file
  of any kind holds `#@~^` by chance and was typed an encoded script, then
  `LIMITS-EXCEEDED` past `--max-object-bytes`; an archive's magic deep in an
  executable's code made it a self-extractor; exav-unpack, exav-grep and the
  viewer read all of a large file to type it.
- **No clean answer for what was not read**: a regexp stopped at
  `--max-regex-steps`, a PCRE past `--max-pcre-bytes` or one the engine cannot
  build, a RAR5 member of an unknown compression version, a split set inside
  an archive over the limit or cut, an input past 4 GiB on 32-bit targets, an
  unreadable DWG or CHM part, an email whose delimiter never comes, an Inno
  Setup installer before 5.1.5, a `.lzma` file cut short, and more.
- **A limit is not damage, and what decoded is scanned**: a 7z or SWF
  dictionary over `--max-object-bytes` is a limit (it was decoded with a
  smaller window and reported damaged); a member cut by the end of its
  archive, a RAR member whose header declares less than its stream, and what
  decoded before damage in RAR, ZIP, 7z, CAB, filesystems and CHM are
  scanned as far as they go. exav-unpack reports a cut member as an error, as
  tar and unzip do.
- **PCRE**: seven wrong answers of the backtracking engine (lookaround, back
  references, conditionals, atomic groups) are fixed.
- **Resource bounds** on executables' tables, YARA ranges and regexps, Excel,
  XAR, tar and RAR5 headers, Office conversion, Visio formulas, drawings,
  nested documents, PPMd, zstd, JPEG XL, JBIG2, bytecode, 7z headers, XML
  trees and password key derivations (7z, RAR5, disk images); recursive
  readers no longer overflow the stack.
- Detections kept: one made before a read of the input failed (it was an
  error), one inside a compressed member that then passes
  `--max-matcher-bytes` (it was `LIMITS-EXCEEDED`), and one behind a damaged
  carved executable (it was `PARTIAL` or `OK`). `--all-matches` and
  `ALLMATCHSCAN` give YARA rules the file's name, as a scan does.
  `--detect packed` names only the packers exav tells.
- Signatures: a nibble wildcard with `::i` counted too many matches; YARA's
  `pe.exports(ordinal)` matches an export's ordinal and `math.abs` of the
  smallest integer is undefined; database lines that do not parse are
  counted as unsupported.
- YARA: a pattern a rule uses at one offset only (`not $a at 0`) is looked
  for there alone, as yara-x does. With a million matches elsewhere
  (`{ 00 00 }` in a file of zeros) the scan was `LIMITS-EXCEEDED`.
- Phishing: a link whose `<a` is followed by a tab or a line break is
  checked, as browsers read it, and a domain under a country's two-label
  suffix (`co.uk`, `com.au`) is told from the others under it.
- Formats: ZOO (large LZD tables, long names), ARJ GOST 40-bit passwords,
  password-protected DWG, compound files with several documents, InstallShield
  cabinets of version 4 and older, more archive types in the base64 of
  scripts and pages; an encrypted PDF that opens with an empty password is
  no longer password-protected for a `\b` or `\f` in its strings.
- Daemon: `FILDES` scans a descriptor from its start (one left at its end was
  scanned as empty, `OK`); an `IDSESSION` is closed after a stream it did not
  read to its end, as clamd closes; the listener retries a transient accept
  failure instead of ending; with `--auto-update` in the pool the signature
  check runs in a child of its own; the Unix socket is bound in a private
  directory; `VERSIONCOMMANDS` lists `SHUTDOWN` and `QUIT` only when allowed.
- exav-unpack no longer makes symbolic links that lead out of the extraction
  directory, `-t` no longer says "No errors detected" after an error, and a
  closed pipe (`exav-unpack -l x.zip | head`) ends it with status 141, not a
  panic.
- Viewer: links with a user name or password are refused; names show control
  and bidirectional characters as U+FFFD; an Office file goes to the reader
  its directory names, not its extension; a `resolve` source is signed again
  on 401 or 403 for every request; a range read is answered with a copy (the
  host's buffer was emptied); rendering fixes across TIFF, BMP, PNM, ICO, DWG,
  DXF, IFC, STL, glTF, JPEG 2000, DDS and Office files.

## [0.0.2] - 2026-10-11

The scanner, rebuilt around one streaming scan; three new projects (a browser
file viewer, image decoders, a perceptual image hash); and a long run of
fuzzing that fixed more than a hundred bounds and decoding bugs.

### Highlights

- **One scan for every input, at any size.** A file, stdin, a FIFO, `INSTREAM`,
  ICAP and HTTP all go through the same pipeline. A file over
  `--max-object-bytes` (256 MiB by default) now gets the full scan (wildcard and
  logical signatures, PCRE, YARA, bytecode, carving, heuristics), read through
  an 8 MiB block cache; it used to get a literal-and-hash pass only. What needs
  the whole object in memory (PE structure, Authenticode, packers, YARA's `pe`,
  `elf` and `dotnet` modules, containers read whole) makes such a file
  `LIMITS-EXCEEDED`, unless something is found. `--all-matches` and
  `ALLMATCHSCAN` list every detection at any size.
- **Faster.** One index of signature literals replaces the automatons; a
  signature with a narrow offset window is checked where it can start; whole-file
  digests are computed once and only when a signature can use them; objects read
  through the block cache are read far fewer times. A prebuilt database is
  smaller and loads faster.
- **DWG and DXF drawings are scanned** (R13 to 2018, ASCII and binary): the
  files an OLE2FRAME embeds are extracted and scanned.
- **`@exav/viewer`**, a new npm package: a file viewer for the browser (PDF,
  images, DWG and DXF, Word, Excel, PowerPoint, CSV, IFC and STL models, video,
  audio, archives), each engine loaded on first use, with a sandboxed mode that
  opens each file in its own `<iframe sandbox>`. Demo at exav.org/viewer/demo/.
- **`exav-render`**, memory-safe decoders for what to draw: TIFF, BMP and other
  raster images, JPEG 2000, JBIG2, fax, DWG, DXF, IFC, STL. **`exav-imagehash`**,
  a crate and a command: perceptual image hashes, with presets equal to
  `sigtool --fuzzy-img` and Python `imagehash.phash`; the scanner's `fuzzy_img#`
  now goes through it.
- **A Helm chart** (`deploy/helm/exav-chart`) and a Kubernetes guide, by
  Bastien Ogier.
- **`exav-unpack` has `unzip`'s command line**: `-l`, `-t`, `-p`, `-d`, `-x`,
  `-o`, `-n`, `-P` and the rest mean what they mean to Info-ZIP `unzip` 6.00,
  with its exit statuses. It extracts every format the library reads, restores
  times, modes and symlinks, never writes through a link, and reads a split ZIP
  (`.z01`) or a RAR volume set from any part.
- Releases carry `exav-unpack`, `exav-grep`, `exav-pe-emu` and `exav-imagehash`
  beside `exav`. exav.org is organised by product.

### Breaking changes

- Removed: `--max-extracted-bytes` (it stops the run with a message naming the
  change: a scan holds 1 GiB, 400M under `--clamav-compat`, and
  `--max-process-bytes` lowers it); `--build-shard-bytes`; exav-core's
  `scan_stream` (use `scan_seekable`); `exav`'s `checksums` feature; the
  `exav-unpack list` and `extract` subcommands (`-l`, `-d DIR`).
- Renamed: environment variables without a flag are `EXAV_DEBUG_*`
  (`EXAV_BC_TRACE` is `EXAV_DEBUG_BC_TRACE`, and so on); the systemd unit is
  `exav.service` (it was `exav-clamd.service`).
- The daemon's signals match clamd's: `SIGUSR2` reloads the signatures and
  `SIGHUP` reopens the `--log` file. `SIGUSR2` used to kill the process.
- A stream that ends before its terminator is answered `ERROR` on `INSTREAM`
  and `EXINSTREAM`. A signature path that loads nothing is an error.
- YARA detections are named `YARA.<rule>` outside `--clamav-compat`. A YARA
  pattern keeps at most a million matches, as yara-x does.
- `--max-process-bytes` also lowers `--max-object-bytes` to a quarter of the
  memory a scan gets: a file past it is `LIMITS-EXCEEDED`, not `out of memory`.
- A scan that fails behind the ICAP listener is a block.
- The published image uses Docker mediatypes, so podman honours its
  `HEALTHCHECK` (by Nastaliss). This drops the buildx provenance attestation.
  The 0.0.1 tags are OCI.

### Added

- `--max-pcre-bytes`, `--min-scan-bytes` (default 6) and
  `--max-pe-emulation-steps`; `--partial-as password-protected=found` reports
  any encrypted member as `Heuristics.Encrypted.*`, as ClamAV's
  `--alert-encrypted` does; the `image-hash` and `phishing` features, on by
  default; `.msu` databases under `--detect pua`.
- Decoding: encrypted RAR with the caller's passwords (headers encrypted
  included), RAR 7 headers, ZIP Shrink, Reduce, Implode and PPMd members, NSIS
  with bzip2, ZIP members found by their local header, ZIP64 included.
- A guide to sizing a server, with the flags for a 4 GB host; a health check in
  the Compose and Kubernetes examples; `make miri`.
- exav-unpack: `Prescan` and `detect_prescanned`, and a modification time on
  `MemberMeta` and `Entry`.

### Changed

- Matching no longer copies an object whole, and PCRE no longer scans a copy of
  it. Bytecode follows ClamAV 1.4.3 in four more places, and its triggers are
  evaluated with the object's container.
- A signature reload lets scans in progress finish. A DMG is walked without
  decompressing its whole disk.
- A compressed stream damaged part way keeps what was decoded before the damage
  and is reported as damaged, not lost or complete. `exav-unpack-wasm`'s
  `list()` decodes nothing it can avoid.
- Dependencies: `bincode` (RUSTSEC-2025-0141) and `serde` are gone from
  `exav-unpack`; the RustCrypto crates move to their current generation
  (`digest` 0.11, `cipher` 0.5); `ureq` 3 for the `http` features, which now
  follows the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment;
  `tlsh2` 1.x, `ext4-view` 1.0 and `lzma-rust2` 0.21 with their upstream
  fixes; the bzip2 decoder is vendored from `bzip2-rs` with a fix.

### Fixed

Found by fuzzing, an arithmetic audit and the ClamAV comparison. The bugs that
could change a verdict:

- **A decompression or parsing bomb now stops at a budget.** About a hundred
  header numbers added or multiplied unchecked are refused: the disk-image
  readers (VMDK, QCOW2, VHDX, NTFS, WIM, ext, FAT, partitions), CHM, DWG
  polylines and hatches, 7z folders, carving, signature files and databases
  past `u32`. ARC, ZOO and `.Z` decoders no longer allocate without limit.
- **A damaged or cut-short member is never `OK`.** Truncated bzip2, Zstandard,
  xz, UPX, NSIS, 7z PPMd, DMG and EGG data, a RAR member failing its CRC, and a
  member cut off by the end of the file are reported as damaged or
  `UNSCANNABLE`.
- **PCRE subsignatures match as ClamAV's PCRE2 does**: bytes above 0x7F,
  offsets, the `g` flag, `\b` and `\B` beside a high byte, and a repeat that can
  match nothing.
- **RAR**: encrypted headers and stored members, the window of each member in
  an archive, the x86, Itanium and ARM filters, empty members in a solid group,
  a volume set missing a volume, a volume numbered 65,535 or 2^64 - 1.
- **ZIP**: members found only by their local header, with other bytes before
  the archive, in ZIP64 form, compressed with an unknown method, with LZMA or
  Zstandard and cut short. `--all-matches` with `--alert-exceeds-max` dropped
  the alert on a decompression bomb and reported a clean scan.
- **Performance and portability**: a YARA `xor(1-255)` pattern cost 255
  comparisons per position; a scan time limit above 100,000,000 seconds was
  refused by macOS and left no limit.
- **Daemon**: the watch of its signature source missed changes, so new
  signatures were not loaded; a worker stopped mid-job answers with `ERROR`
  instead of closing the connection; scanning a URL took a server that answered
  a range request with the whole object (`200`, not `206`) as the range, and is
  an error now.
- **Emulator and decoders**: a panic on a packed file with a bad import
  directory; the x86 decoder sized `UMONITOR`'s register by the operand size;
  a PE whose parse failed over one malformed directory lost the rest.
- **Documents**: PDF encryption (revision 4, 40-bit RC4), encrypted DMG and
  workbooks, VBA projects, lenient compound files, `Ole10Native` objects, GIF
  extension blocks, HTML and text signatures, JPEG checks under
  `--detect broken-media`, and `fuzzy_img#` hashes now computed as ClamAV 1.4.6
  does.
- An object whose first read failed made the safetensors sniff panic.

## [0.0.1] - 2026-09-16

First public release. Everything below is new, so this section describes what
the project *is* rather than what changed in it.

### The scanner

- **ClamAV-compatible.** Reads CVD/CLD containers and the `.ndb`/`.ldb`/`.hdb`/
  `.mdb`/`.cdb`/`.hsb`/`.pdb`/`.cbc` signature families, speaks the clamd
  protocol, and matches `clamscan`'s output and exit codes, except the
  documented fourth exit code: where ClamAV answers `OK` for a file it gave up
  on, exav answers `PARTIAL` (exit 3).
- **Never a silent clean.** A file that could not be fully examined is reported
  `LIMITS-EXCEEDED`, `UNSCANNABLE` or `PASSWORD-PROTECTED`, never `OK`. This is
  the invariant the rest of the design serves; where ClamAV returns `OK` for a
  file it gave up on, exav does not.
- **Dozens of container formats**, nested arbitrarily deep, all extracted in memory
  under decompression-bomb budgets: archives, disk images, filesystems,
  OLE/OOXML documents, PDF, email, and installer formats. Each is its own Cargo
  feature, so a ZIP-only build is a real build.
- **A native YARA engine** with no `libyara` and no runtime code generation,
  checked against `yara-x` by compiling the same rules with both and comparing
  the matching-rule sets.
- **A sandboxed x86-32 emulator** that unpacks runtime-packed executables by
  running the packer's own stub and capturing the image it rebuilds, so the
  original program is scanned whatever it was packed with.

### Memory safety

`#![forbid(unsafe_code)]` on every crate except `exav`, whose only
exception is the prefork daemon's process management (`fork`, `waitpid`,
`setrlimit`, descriptor passing). No scanned byte reaches any of it.

The x86 decoder, the one component a scanned file drives directly, supplying
control flow rather than data, is `exav-x86`: dependency-free, safe, and
checked instruction by instruction against an independent decoder over
94,245,255 decode sites from real packed malware, agreeing on every one.

### Not included

- No bundled signature URLs. Update sources are supplied by the operator.
- No digital-signature verification of downloaded databases, and no rsync.
- The x86 decoder covers 32-bit protected mode in full, including VEX, EVEX
  and XOP, but only 32-bit mode: no REX, no RIP-relative addressing, no 64-bit
  forms. The emulator runs 32-bit packer stubs.
