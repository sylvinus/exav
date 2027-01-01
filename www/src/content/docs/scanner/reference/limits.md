---
title: Limits and tuning
description: Every bound exav applies to a scan, from the in-core budgets to the kernel backstops, and which one to change when a scan reports LIMITS-EXCEEDED.
---

A scanner is handed files chosen by an attacker, so every stage is bounded. The
bounds measure different things, and reaching any of them produces
`LIMITS-EXCEEDED` rather than a clean result, unless
[`--partial-as`](/scanner/reference/cli/#what-an-unscannable-object-becomes) says
otherwise.

## The in-core budgets

These act first, and they are the ones that produce a verdict. The engine field
column is for [library users](/subprojects/exav-core/) (`Limits` in exav-unpack,
`ScanOptions` in exav-core).

| CLI flag | Engine field | Default | What it stops |
|---|---|---|---|
| `--max-input-bytes` | `ScanOptions::max_scan_size` | no limit | A top-level input too big to take whole (its first bytes still get the whole scan) |
| `--max-object-bytes` | `Limits::max_buffer_bytes` (`ScanOptions::limits`) | 256 MiB | The largest single object held in memory; a larger file or member is read through a block cache or a temporary file. Also the PDF object table of bytecode and a GPT entry array, and the input, memory and decompressed part of the office converters that read DOC, XLS, PPT, iWork and flat XML files for their text, whose counts of cells, paragraphs, sheets, slides and shapes grow in proportion to it from their defaults (4,000,000 cells, 5,000,000 paragraphs, 4,096 sheets at 256 MiB); off, they follow `--max-extracted-bytes`. Also what a reader of one format holds whole: the table of contents of a xar, the index of an xz stream with no check, a run of a DMG, a directory listing of a SquashFS or EROFS image, the header of an rpm, a metafile of an Office drawing, the member the ZIP encryption probe decodes and the space searched for members a ZIP directory omits, the runs of one file of an NTFS or ext volume (24 or 32 bytes each), the image of an unpacked executable (half of it), the pages of its emulator (a quarter) and its dump (an eighth), the output of the script normaliser (a quarter, with a buffer of twice that), what the inline pictures of one page of a PDF decode to when `--qr` reads them (in all, and charged to `--max-extracted-bytes`) and any image decode; the hash behind `fuzzy_img#` signatures may take twice this beside the object (512 MiB at the default, as ClamAV; about 179 megapixels of RGB) for the decoded pixels, the grey copy where one is made beside them and the resize, `LIMITS-EXCEEDED` past it, and an image of more than 512 MiB of pixels has no hash, as in ClamAV. Also, in proportion to it from their values at 256 MiB, with `off` lifting them: the backtracking stack of a PCRE subsignature (1,000,000 branches), the sets of positions the body-signature verifier can still reach (1,048,576 intervals), a bytecode function's frame and what a bytecode program fills in one go (a zero-fill, `memset`, the environment block; 16 MiB), the 64 KiB a document's text has beyond four times its size, a picture of a PDF read for its text (134,217,728 pixels), and in a drawing the entities (524,288, one for 512 bytes), the items of one entity (4,000,000), one string (1 MiB) and the warnings kept (1,000); one that is reached ends the scan `LIMITS-EXCEEDED` unless something is found, and its reason names this flag |
| `--max-matcher-bytes` | `Limits::max_scanned_bytes` | 10 GiB | Cumulative bytes fed to the matcher, and the bytes a member with no spill file is decoded again for |
| `--max-hole-bytes` | `Limits::max_hole_bytes` | 10 GiB | Cumulative bytes of holes (the unwritten stretches of sparse files in a filesystem image) fed to the matcher as zeros; they count here and not toward `--max-matcher-bytes` |
| `--max-pcre-bytes` | `ScanOptions::max_pcre_bytes` | no limit (100 MiB under `--clamav-compat`) | PCRE subsignatures on an object larger than this, which then do not match; the scan is reported incomplete, except under `--clamav-compat` |
| `--max-regex-steps` | `ScanOptions::max_regex_steps` | 2,000,000 steps per MiB, an object counting as at least 50 MiB (100,000,000 steps) | The work one PCRE subsignature (lookaround or back reference) or one YARA regexp pattern may do on an object, by the object's whole size; a search that reaches it stops, and the scan is `LIMITS-EXCEEDED` unless something is found |
| `--max-yara-steps` | `ScanOptions::max_yara_steps` | 20,000,000 steps | The condition-evaluation steps all the YARA rules of one scan may take together, plus one step per KiB a `hash` or `math` call reads; a condition that runs out does not match, nor do those after it, and the scan is `LIMITS-EXCEEDED` unless something is found |
| `--max-matcher-steps` | `ScanOptions::max_matcher_steps` | 2,000,000 steps per MiB, an object counting as at least 256 MiB | The verification of body signatures with wildcards and gaps in one object, and a 32nd of it for one group of signatures sharing an anchor; past either the search stops, and the scan is `LIMITS-EXCEEDED` unless something is found |
| `--min-scan-bytes` | `ScanOptions::min_scan_bytes` | 6 bytes | Every check on an object smaller than this, which then counts as clean; `0` scans every object |
| `--max-pe-emulation-steps` | `Limits::max_pe_emulation_steps` | 1,000,000,000 | Emulator instructions across all packed executables in one file |
| `--max-pe-stub-steps` | `Limits::max_pe_stub_steps` | 1,000,000,000 | Emulator instructions for one packed executable; past it the image the stub rebuilt so far is still scanned, and the scan is `LIMITS-EXCEEDED` unless something is found |
| `--max-pe-idle-steps` | `Limits::max_pe_idle_steps` | 64,000,000 | Emulator instructions a stub may run without writing a page it has not written before; the run then stops, and that is a limit reached unless the stub had written every page of the sections it was filling |
| `--max-unpack-depth` | `Limits::max_recursion` | 16 | Nesting depth, containers inside containers |
| `--max-members` | `Limits::max_members` | 100000 | Member-count blowup; also MFT records, ISO and UDF directories and partition table entries, and the entries an ARC, ZOO, InstallShield Z or WIM image is walked through (the resources and the directory entries of a WIM) |
| `--max-extracted-bytes` (lowered by `--max-process-bytes`) | `Limits::max_extracted_bytes` | 1 GiB (400M under `--clamav-compat`) | What formats that decode a member into memory themselves have produced so far in one scan; never released. A member handed over as a stream is not counted (ZIP, 7z, TAR, CAB and the stream codecs): the scan holds it up to `--max-object-bytes` and reads a larger one in place or from a spill file, within `--max-matcher-bytes` |
| `--max-bytecode-memory-bytes` (lowered by `--max-process-bytes`) | `Limits::max_bytecode_memory_bytes` | 256 MiB | What one run of a bytecode signature holds: its `malloc`s, its call frames and the globals it reads, and the most one buffer it extracts may take; past it the run stops as incomplete |
| `--max-list-items` | `Limits::max_list_items` | 1048576, growing with `--max-object-bytes` | Entries of one list of an office document read for its text (cells of a table row, comments of a sheet, drawings of a slide), with `text-office`; further ones are left out |
| `--max-bytecode-steps` | `Limits::max_bytecode_steps` | 1,000,000,000 | The instructions one run of a bytecode signature may execute; a run that reaches it stops as incomplete, and the scan is `LIMITS-EXCEEDED` unless something is found |
| `--max-kdf-rounds` | `Limits::max_kdf_rounds` | 4,194,304 | The password derivation work one scan may spend, in PBKDF2 iterations: RAR 5 and disk image derivations count their iterations, a 7z or RAR 3 one a sixteenth of its SHA-256 or SHA-1 rounds; AES ZIP and ARJ GOST members count too. A derivation past it is not made: the member is still reported encrypted, with a reason naming the flag, and the scan is `LIMITS-EXCEEDED` unless something is found. RAR 5 archives at the default count use 32,768 of it for each password, so it allows 128 |
| `--max-page-links` | `Limits::max_page_links` | 4096 | Links whose label differs from their target kept from one document for the phishing check, and the links of one document looked up in the phishing allow-list (`.wdb`), one lookup for each link that would otherwise be reported; a further one is dropped, or not looked up, and the scan is `LIMITS-EXCEEDED` unless something is found |
| `--object-cache-bytes` (lowered by `--max-process-bytes`) | `ScanOptions::object_cache_bytes` | 32 MiB | Memory held by the block cache of each object read in place, by the decoded units a virtual disk or DMG image keeps, and by the state tables of each direction of a YARA regexp searched alone; not a limit on what is scanned, only on how often the source is read again. A VMDK whose grains are over half of it is not read |
| `--object-cache-block-bytes` | `ScanOptions::object_cache_block_bytes` | 1 MiB | The unit of that cache, and of a request that does not continue the previous one over HTTP |
| `--http-request-bytes` (lowered by `--max-process-bytes`) | `ScanOptions::http_request_bytes` | 8 MiB | The most one HTTP range request fetches, and holds while it is read |
| `--http-timeout-secs` | `ScanOptions::http_timeout_secs` | 120 s | The most one HTTP request takes, its body included |
| `--http-max-redirects` | `ScanOptions::http_max_redirects` | 10 | Redirects followed to reach an HTTP object |
| `--max-compression-ratio` | `Limits::max_compression_ratio` | 1000 | A member that decodes to more than this many times its size in its container, once it is past `--max-object-bytes`; it is left out and the other members are still scanned |
| `--max-carved-executables` | `Limits::max_carved_executables` | 16 of each kind | PE, ELF or Mach-O images [carved](/scanner/reference/formats/#found-inside-other-files) from one object |
| `--max-carved-archives` | `Limits::max_carved_archives` | 32 | Archives carved from one object |
| `--max-base64-payloads` | `Limits::max_base64_payloads` | 8 | Executables or archives [decoded from the base64 runs](/scanner/reference/formats/#found-inside-other-files) of one text |
| `--max-base64-runs` | `Limits::max_base64_runs` | 64 | Base64 runs of one text that start like an executable or an archive and are decoded to see |
| `--max-page-assets` | `Limits::max_page_assets` | 256 | Base64 assets (`data:` URIs, inline images) decoded from one page of HTML or flat-XML Office, and Script Encoder scripts decoded from one text |

Each bound has one spelling; `clamscan`'s names (`--max-filesize`,
`--max-scansize`, `--max-files`) are refused with an error naming the exav flag.
See [the flag matrix](/scanner/reference/clamav-flag-matrix/).

`--max-extracted-bytes` is the total a scan may decode whole. It counts the
members that a format decodes into memory itself (OLE streams, PDF streams, RTF
objects, installers, decrypted members and the like), added up over the scan; a
member handed over as a stream is not in it: the scan holds one up to
`--max-object-bytes` and reads a larger one in place or from a spill file, so a
ZIP, 7z, TAR or CAB that unpacks to several gigabytes is scanned, within
`--max-matcher-bytes`. It is 1 GiB (400M under
`--clamav-compat`), `off` or `0` removes it, and `--max-process-bytes` lowers
it, together with `--max-object-bytes` and `--max-bytecode-memory-bytes`, to what fits
the memory a scan gets (see
[the kernel backstops](#the-kernel-backstops)): beside an object held whole,
the hash of an image can take twice as much again, for its pixels, their grey
copy and the resize, so one
object is kept to a quarter of that memory, and the total to what leaves room
for those plus a tenth. Matching makes no other copy of an object but a
lowercase one of at most 16 MiB. The
default 2 G changes neither the default limits nor `--clamav-compat`'s.

`--clamav-compat` sets `--max-input-bytes` to 100M, `--max-unpack-depth` to 17
and `--max-members` to 10000, and holds 400M per file in total: ClamAV's scan
size. The largest object held whole stays at `--max-object-bytes`.

### A value for one format

`--max-members`, `--max-object-bytes` and `--max-compression-ratio` also take a
value for one format, after the plain value or alone:
`--max-members 10000,ntfs=1000000`. The library has them in
`Limits::per_format`. [Command line](/scanner/reference/cli/) says how each
applies.

### `0` and `off`

- On a limit (every `--max-` flag except `--max-unpack-depth`, which includes
  `--max-jobs-per-worker`, plus `--http-timeout-secs`, `--max-update-bytes`,
  `--update-timeout-secs` and `--max-update-backoff-secs`, and `?request-secs=`,
  `?max-requests=` and `?queue-secs=` on a listener's address), `0` and `off`
  both mean no limit. An explicit `0` wins
  over the `--clamav-compat` default. On `--startup-wait-secs` and
  `--shutdown-wait-secs`, `0` and `off` both mean no wait.
- Where no limit would be unsafe, there is no `off`: `--max-unpack-depth` (each
  level costs stack), `?idle-secs=` and `?max-header-bytes=` on a listener's
  address (a client could hold a connection forever). `0` is refused too, but
  for `--max-unpack-depth`, where it opens no container.
- `?session-secs=` and `?reply-secs=` on a listener's address are off when the
  key is absent, and refuse `0` and `off`: leaving the key out already says no
  limit, and a `0` that elsewhere means none would here read as no time at all.
- On a period (`--update-interval-secs`, `--metrics-secs`, `--slow-scan-secs`),
  `off` turns it off and `0` is refused, because a zero-second period reads as
  "always".
- Where `0` is a value in its own right, `off` says something else:
  `--spill-threshold-bytes 0` spills every stream at once and has no `off`
  (`--spill-dir off` keeps streams in RAM); on an ICAP address,
  `?preview-bytes=0` previews headers only and `off` leaves the header out, and
  `?options-ttl-secs=0` expires at once and `off` never does. `--min-scan-bytes 0` scans every
  object and has no `off`. `--http-max-redirects 0` follows no redirect, and
  `off` follows any number.
- A threshold of findings (`--dlp-credit-cards`, `--dlp-ssns`) refuses `0`,
  which would alert on every file; leave the flag out instead.
- `--workers` refuses `0`; the in-process model is `--workers threads`.

Notes:

- **`max_buffer_bytes` bounds one buffer, not their sum.** A container, its
  member and that member's member can each be mid-scan at once. The bound on
  total live memory is `max_extracted_bytes`.
- **A member a format decodes whole that is past `--max-object-bytes` is left
  out**, what was decoded of it counts toward `--max-extracted-bytes`, and the
  other members of its container are still scanned; the container is then
  `LIMITS-EXCEEDED` unless something is found. A member its container says is
  larger than what is left of `--max-extracted-bytes` is left out before it is
  decoded, unless the file ends inside it, and the walk goes on; one that
  decodes past what is left ends the walk of its container there.
- **`max_scanned_bytes` is a CPU bound.** It counts bytes fed to the matcher,
  not bytes held in memory. Raising it costs only scan time. The bytes hashed
  for a PE's section hashes and read for their entropy count toward it too, and
  so does every byte of a member [decoded again](/scanner/concepts/streaming-memory/#decoded-again)
  for want of a spill file.
- **The LZMA dictionary of every reader but xz may reach 64 MiB, or
  `--max-object-bytes` when that is larger.** A stream that declares more is
  read to that window and then is `LIMITS-EXCEEDED`.
- **What the YARA modules copy counts toward `--max-object-bytes`**: the names
  an executable's imports, exports, sections, symbols and .NET tables refer
  to, as they are copied for the `pe`, `elf` and `dotnet` modules and the
  import hash.
- **`max_compression_ratio` is the weak one.** The input size it divides by is a
  header field the attacker wrote, so it is a cheap early filter; the byte
  budgets are what hold. It is asked only of a member whose output passes
  `--max-object-bytes`: below that a member is held in memory and the memory
  limits bound it, and with `--max-object-bytes off` there is no output to pass
  it. A member over the ratio is left out, what was decoded of it counts toward
  `--max-matcher-bytes`, and the other members of its container are still
  scanned; the container is then `LIMITS-EXCEEDED` unless something is found.

One more bound is charged against the rules rather than the file: a scan
gets `--max-yara-steps` (20 million by default) YARA condition-evaluation steps,
shared by every rule in the set and every object of the file; a `hash` or `math` call also costs one step
per KiB it reads.
A YARA range loop takes its size from the rule text, so
`for any i in (0..200000000)` would otherwise stall every scan. A YARA string also
keeps at most one million matches per buffer; one a rule uses at one offset only
(`$a at 0`) is looked for there alone. A scan whose rules run out of steps,
or whose strings reach that count, is reported `LIMITS-EXCEEDED` unless a rule
matched; real feeds use a few million steps for a whole scan.

## Streams: the spill budgets

A stream (`INSTREAM`, stdin, an ICAP or HTTP body) is held in RAM up to a threshold and
then in a temporary file. Reaching one of these budgets has what was held
scanned, and is `LIMITS-EXCEEDED` unless that finds something.

A member that decodes past `--max-object-bytes` is written to a temporary file
too. Where there is none (`--spill-dir off`), or `--max-spill-bytes` or
`--max-total-spill-bytes` leaves no room for it, the member is not cut: it is
decoded again from its start for each read that goes back, and what goes back,
with what the container's reader decodes to reach the member each time, counts
toward `--max-matcher-bytes` (see
[decoded again](/scanner/concepts/streaming-memory/#decoded-again)).

| Flag | Default | Bounds |
|---|---|---|
| `--spill-threshold-bytes` | 16 MiB | RAM held per object before it spills; with `--spill-dir off`, the most held at all |
| `--max-spill-bytes` | 2 GiB | Temporary-file space for one object; a member past it is decoded again |
| `--max-total-spill-bytes` | 8 GiB | Temporary-file space for every in-flight object in one process; a member that does not fit is decoded again |

See [Buffering a stream](/scanner/reference/cli/#buffering-a-stream-spill) for how they
nest and what `--spill-dir off` changes.

## Requests, updates and databases

| Flag | Default | Bounds |
|---|---|---|
| `--max-request-files` | 1024 | Files in one `EXINSTREAM MULTI` request; a request past it is answered with an error |
| `--max-update-bytes` | 4 GiB | One download of the updater, after gzip is decoded |
| `--update-timeout-secs` | 300 | One request of the updater |
| `--max-update-backoff-secs` | 86400 | The wait after a server refused the updater |
| `--max-database-bytes` | 2 GiB | One signature file, read or unpacked; a database past it is not loaded |

The files of one `EXINSTREAM MULTI` request share one `--spill-threshold-bytes`
of memory and the rest spills. With `--spill-dir off`, each keeps that threshold
and `--max-process-bytes` bounds them together; without that setting they share
the one threshold. Each spilled file holds a descriptor: the daemon raises its
limit on open files to the hard one at start, and a request that still runs out
is answered with an error.

A clamd connection past `?max-connections=`, and a command that no worker is
free to take, wait `?queue-secs=` (30 s) on the address, then are answered
`ERROR`.

An HTTP listener holds `?max-connections=` (100) connections, one request each,
and reads at most 8 KiB of a request's line and headers. A request has
`?request-secs=` (600 s) to arrive and waits `?queue-secs=` (30 s) for a
worker. `?keepalive=` is 1 to 3600 seconds. See the
[HTTP guide](/scanner/guides/http/).

## QR codes

With `--qr` (feature `qr`, a default), the reading of the QR codes in one image is
bounded. Past any bound the scan is `LIMITS-EXCEEDED`, unless something is
found. `off` or `0` removes the bound. The time, the pixels and the codes
bound a page that is drawn too; the last three bound the drawing itself.

| Flag | Default | Bounds |
|---|---|---|
| `--max-qr-pixels` | 50000000 | Pixels an image may have to be read |
| `--max-qr-millis` | 5000 | Milliseconds the reading of one frame of an image may take (a picture has one, each frame of an animation or an icon file its own); the reader is stopped wherever it is |
| `--max-qr-codes` | 64 | QR codes read in one image |
| `--max-qr-finders` | 1000 | Finder patterns found in one image |
| `--max-qr-grids` | 256 | Groups of three finder patterns tried as a QR code in one image |
| `--max-qr-frames` | 64 | Frames or entries read from one file that holds several (a GIF, an animated PNG or WebP, an ICO); each is read under the limits above |
| `--max-qr-draw-ops` | 2000000 | Shapes (each polygon a shape is made of counts) kept of one page of a PDF, or one layout of a DWG or DXF, whose drawing is read for codes (a build with `text-pdf`) |
| `--max-qr-pages` | 32 | Pages of one PDF or Office file, or layouts of one DWG or DXF, that are drawn and read for codes |
| `--max-qr-grid-cells` | 4000000 | Cells (squares of one module's size) of the grid a drawn code is read in |

### What --qr costs

`--qr` is off by default because it makes scans slower, documents most of all. A
signature scan reads the bytes of a document; `--qr` also draws its pages, as a
viewer would, and searches each picture.

These times were measured on a small ARM virtual machine, with a database of one
signature, on test files under 20 MB that are harder to draw than everyday ones:

| Files | Without `--qr` | With `--qr` | Slowest with `--qr` |
|---|---|---|---|
| 230 PDFs | 0.01 s for the median file, 12 s in all | 0.09 s for the median file, 89 s in all | 16 s |
| 42 Office files | 0.02 s for the median file, 1.6 s in all | 1.6 s for the median file, 104 s in all | 11 s |

- A page of a PDF took 0.08 s in the median file, and up to 1.8 s on average in the
  slowest. Expect a document to cost that much for each of its pages.
- A page that is blank, or that holds only one stored picture such as a scan, is
  not drawn: the picture is searched as it is.
- A document that exav could not draw or search entirely is `PARTIAL` with `--qr`
  when nothing is found: it has more than `--max-qr-pages` pages, for example, or
  characters that no font of exav has. In these files, 7 of the 230 PDFs and 16 of
  the 42 Office files were `PARTIAL` or `ERROR` only because of `--qr`.
- A picture is decoded and searched, which `--max-qr-millis` bounds. A file with
  no picture and no page costs nothing more.

Before turning it on for a busy server, measure it on your own files. Two settings
bound the cost: `--max-qr-pages` lowers the number of pages drawn, and
`--max-scan-secs` bounds the whole scan.

## Thumbnails

With `--thumbnail` (a build with the `thumbnail` feature), each drawing of the
daemon is bounded. Past a bound there is no picture and the answer gives the
reason; the verdict does not change. `off` removes the bound.

| Flag | Default | Bounds |
|---|---|---|
| `--max-thumbnail-secs` | `10` | The time one drawing may take |
| `--max-thumbnail-edge` | `512` | The longest side of the picture; a larger box is reduced |
| `--max-thumbnail-bytes` | `512M` | The address space a drawing may add to its worker, and the largest object drawn |
| `--max-thumbnail-pixels` | `50000000` | The pixels of an image decoded for drawing |

See [Thumbnails](/scanner/guides/daemon/#thumbnails).

## The kernel backstops

Unix only. They catch what the in-core budgets cannot see: an allocation inside
a third-party decoder, or a loop that produces no output.

| Flag | Bounds | Default | Where it applies |
|---|---|---|---|
| `--max-scan-secs SECS` | Wall clock, and CPU time in the pool | 120 in the pool, unset otherwise | Per job in the worker pool (a clamd command that scans, or one ICAP or HTTP scan); the whole run in a one-shot scan, which the limit ends where it is, the files after it unscanned, with the exit status of what was found by then (`1` for a detection, `2` for an error) and otherwise the one `--partial-as` gives a `LIMITS-EXCEEDED` (`3`). A folder scan of several files at once first prints what is done and [names the files not scanned](/scanner/reference/verdicts/). Refused under `--workers threads`. |
| `--max-process-bytes SIZE` | Address space (`RLIMIT_AS`) | 2G in the pool, unset otherwise | Per worker in the pool; the whole process in a one-shot scan or under `--workers threads`. |

An ICAP or HTTP scan is a job of the pool like a clamd one, and both limits apply
to it in its worker. The time its object takes to arrive is not part of it: the
child that holds the connection receives the object first, bounded by
`?request-secs=`. A scan stopped at its time or CPU limit is `LIMITS-EXCEEDED`,
following `--partial-as`; one whose worker dies or aborts gets the block page on
ICAP, where neither closes the connection, and `500` with `ERROR` on HTTP.

Setting `--max-process-bytes` also keeps what a scan holds inside it:
`--max-object-bytes` is lowered to a quarter of it, and the 1 GiB extraction
total to what leaves room for an image decoded from the largest object and its
grey copy (twice its size) plus a tenth. `--object-cache-bytes` and
`--http-request-bytes` are each lowered to an eighth of it. The in-core cap
then fires first and reports a limit instead of the kernel killing the scan. In the pool, the per-worker figure is
also lowered to what the host can back: RAM, less a third for the rest of the
system, less the shared database, divided by `--workers`. A daemon job stopped
by `--max-scan-secs` is answered `LIMITS-EXCEEDED` before its worker exits. In
the pool a command and its data, or an ICAP or HTTP object, are received before a worker
takes the job, so the time a client takes to send them does not count, as with
ClamAV's `MaxScanTime`; `?request-secs=` bounds it.

For a worked example on one machine, see [sizing a server](/scanner/guides/sizing/).

## What the layers cannot reach

Two failure modes escape every in-process bound:

- **An allocation large enough to abort.** Rust aborts rather than unwinding, so
  the per-file panic boundary cannot catch it.
- **Stack exhaustion** inside a single parser. `max_recursion` counts containers,
  not recursive descent within one file's grammar.

Only the kernel layer reaches these: on by default in the worker pool, opt-in
elsewhere.

The worker pool contains both, for clamd, ICAP and HTTP: `RLIMIT_AS` bounds each
worker, and a worker that dies is replaced, so one hostile file costs one job
(for ICAP, one request, answered with the block page; for HTTP, one answered
`500`). The pool's clamd, ICAP and HTTP children hold the connections and not the
scans, and have no such cap: if one dies it is replaced too, but every connection
it held goes with it. What the buffered bodies of an ICAP or HTTP child hold is bounded by `?max-connections=` times
`--spill-threshold-bytes`, and the clamd child's uploads held in memory also by
`--max-process-bytes` over all of them: past it they spill. A
one-shot run applies the same rlimits when
`--max-process-bytes` / `--max-scan-secs` are set, but there is no second
process to fall back on, so the run ends. A
[library embedding](/subprojects/exav-core/#read-this-first-you-supply-the-bounds) gets neither unless the host process
sets the rlimits itself.

An in-process allocation counter would not help: refusing an allocation is only
an error the caller can handle where the code asked fallibly (`try_reserve`), and
almost none of exav's decoder dependencies do; elsewhere a refusal aborts just as
exhaustion would. Address space is the layer that can say no.

## Which one do I change?

The verdict reason names the budget that stopped the scan. Read it first: the
flags bound different quantities, and raising the wrong one changes nothing.

- A large archive of ordinary files: `--max-members`.
- The total a scan decodes whole: `--max-extracted-bytes`. If
  `--max-process-bytes` lowered it (exav says so at startup, with the figures),
  raise that first (in the pool, only as far as the host's RAM allows); past
  that point raising this one changes nothing.
- A bytecode signature that stops as incomplete: `--max-bytecode-memory-bytes`.
- One large file, or one large member of an archive: `--max-object-bytes` (and
  `--max-input-bytes` if you set one). Under `--max-process-bytes` it is also
  capped at a quarter of that.
- A member streamed past the matcher budget, or decoded again past it:
  `--max-matcher-bytes`.
- A scan of a large file or an `http(s)://` object that works but is slow: not a
  limit, so no verdict names it. The object is read from its source several times
  over, and a request or read per block; see `--object-cache-block-bytes`,
  `--object-cache-bytes` and `--http-request-bytes`, and the
  [block cache](/scanner/concepts/streaming-memory/#the-block-cache) for the
  figures.
- Deeply nested archives: `--max-unpack-depth`.
- Many packed executables in one file: `--max-pe-emulation-steps`; one packed
  executable whose stub needs more than its budget: `--max-pe-stub-steps`.
- A stream past a spill budget: `--max-spill-bytes`, `--max-total-spill-bytes`,
  or `--spill-threshold-bytes` under `--spill-dir off`.
- A scan that never returns: `--max-scan-secs` in the pool (clamd, ICAP or HTTP) or a
  one-shot run, and consider whether you want the file scanned at all. Under
  `--workers threads` a scan has no time bound; it is bounded by work
  (`--max-matcher-bytes`, `--max-pe-emulation-steps`, `--max-pe-stub-steps`,
  `--max-unpack-depth`, `--max-members`).

Raising a limit trades resources for reach. The defaults keep a scan of hostile
input bounded on a modest host; a build server scanning its own artifacts can
afford to be more generous than a mail gateway.
