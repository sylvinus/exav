---
title: CLI reference
description: Every exav command-line flag, from targets and scanning limits to output, listeners, and the ClamAV-compatibility preset.
---

`exav [OPTIONS] [PATH]...`

Scan `PATH`(s), files or directories, for malware. `-` reads stdin. An
`http(s)://` target is scanned over range requests (needs an `http-scan` build
and `--allow-http-scan`). With no real signatures loaded, exav refuses to run
unless `--allow-no-db`.

`exav --help` is the authoritative list; this page mirrors it.

```sh
exav /data                                   # one-shot scan, recursive
exav --listen clamd:///run/exav.sock         # clamd-compatible daemon
exav --connect /run/exav.sock /data          # hand files to that daemon
exav --auto-update --sig-sources https://mirror.example/db/   # updater only
```

## How a setting is decided

An explicit flag wins, then its `EXAV_*` variable, then the default
(`--max-input-bytes` reads `EXAV_MAX_INPUT_BYTES`; `exav --help` prints the
`[env: …]` line under each). A repeatable flag named on the command line replaces
its variable rather than merging with it. [Configuration](/scanner/reference/configuration/)
has the details: booleans, which variables split on commas, and the diagnostic
variables.

## Targets, filters and logging

| Flag | Description |
|---|---|
| `PATH...` | Files or directories to scan. `-` reads stdin. A named directory is scanned recursively. |
| `--no-recursive` | Scan only the files directly inside a named directory. |
| `--files-from <FILE>` | Read paths to scan from `FILE`, one per line (`-` reads the list from stdin). Blank lines and `#` comments are skipped; the paths merge with any on the command line. |
| `--exclude <REGEX>` | Skip files whose path matches (repeatable). |
| `--exclude-dir <REGEX>` | Skip directories whose path matches (repeatable). |
| `--include <REGEX>` | Only scan files whose path matches (repeatable). |
| `--bell` | Sound a bell on detection. |
| `--log <FILE>` | Append every result line to `FILE` as well as stdout. Opened before scanning starts, so a bad path fails immediately. A listener reopens it on `SIGHUP`, as clamd does, so logrotate can move it. |

`--log` adds to stdout rather than replacing it, so pipes keep working. On a
listener it records what the daemon answered: on clamd one line per scan
command, under the daemon's view of the target (`stream:` for a streamed scan,
`fd:` for a passed descriptor), on ICAP and HTTP the scans that are not clean.
`PING`, `VERSION` and `STATS` are not logged.

### `--files-from` and the daemon

The list is expanded before the mode is chosen, so it works the same for a local
scan and for a `--connect` client. Paths are sent to the daemon as paths, so the
daemon must be able to see them; otherwise send the contents (see
[`--send-as`](#sending-a-file-the-daemon-cannot-open)).

## Signature sources

| Flag | Default | Description |
|---|---|---|
| `-d`, `--database <PATH>` | none | Load this file or directory instead of `--sig-dir`. A directory of signature files (`.cvd`/`.ndb`/`.hdb`/…) is loaded recursively, skipping hidden subdirectories. A prebuilt `.exavdb` loads only when named as the file itself; inside a directory it is skipped. |
| `--sig-dir <DIR>` | `/var/lib/exav` | The directory signatures live in, loaded when `-d` is not given. |
| `--no-sandbox` | off | Linux on x86-64, ARM64 and RISC-V 64. exav has the kernel refuse it, for good, to start a program and to load new machine code: it does neither. This keeps both rights. |
| `--allow-no-db` | off | Testing only. Run against the built-in EICAR-only baseline when no real database is present, instead of refusing. |
| `--max-database-bytes <SIZE\|off>` | `2G` | The most one signature file may take: the file read, and what a `.cvd`/`.cld` unpacks to. A database past it is not loaded. A prebuilt `.exavdb` is not bounded by it. |
| `--build-db <FILE>` | none | Compile the loaded signatures into a prebuilt `.exavdb` and exit; the directory of `FILE` is made if it does not exist. Refused with `--listen` and with paths to scan. |

`--auto-update` writes to `-d` when it is given, and to `--sig-dir` otherwise,
so the updater and the server of a two-container deployment name the same
volume.

## Signature lifecycle

`--auto-update` keeps the signature source current while the process runs. Add it
to a listener, or to a one-shot scan that should fetch first. It:

1. creates the signature directory and fetches every configured source before the
   first load;
2. where a sidecar owns the directory, waits `--startup-wait-secs` for it to be
   filled;
3. re-checks the sources every `--update-interval-secs` (at least 60 seconds) and
   hot-reloads on every change;
4. can pull a prebuilt `.exavdb` from `--db-url` instead of signature files, with
   the same change detection and reload.

Serving with no real signatures is refused in every case, including on a reload:
an emptied volume keeps the database already loaded.

| Flag | Default | Description |
|---|---|---|
| `--auto-update` | off | Bootstrap, refresh and hot-reload the signature source. Fetching needs an `http-update` build; Unix only. |
| `--sig-sources <URL\|FILE>` | none | Where to fetch from. Repeatable (comma-separated in the environment); the sources merge. |
| `--db-url <URL>` | none | A prebuilt `.exavdb` to pull and serve instead of signature files, saved to `-d` when given, else `<--sig-dir>/remote.exavdb`. Basic auth via `user:pass@`. Refused for an updater (no listener, no paths): it is served, not written for another process. |
| `--startup-wait-secs <SECS\|off>` | `1800` | With `--auto-update` and no source to fetch: how long to wait for a sidecar to populate an empty signature directory. `0` or `off` does not wait. Does nothing otherwise. |
| `--update-interval-secs <SECS\|off>` | `7200`, or `300` with `--db-url` | Seconds between source re-checks, at least 60; `off` fetches at startup only (refused for an updater with no listener, which would then do nothing). A server that answers `429`, `403` or with `Retry-After` is left alone for as long as it asks, or longer at each refusal, `--max-update-backoff-secs` at most. |
| `--max-update-backoff-secs <SECS\|off>` | `86400` | The longest a server that refused a check is left alone, whatever its `Retry-After` asks. |
| `--max-update-bytes <SIZE\|off>` | `4G` | The largest file the updater downloads, counted after gzip is decoded; a larger one is refused and the copy on disk is kept. The download is held in memory. |
| `--update-timeout-secs <SECS\|off>` | `300` | Seconds one request of the updater may take, from connecting to the last byte; a name lookup is bounded by the system's resolver instead. |

`--auto-update` with no `--listen` and no paths is the updater half of a
two-container deployment: it keeps the signature volume current and loads no
database of its own.

### `--sig-sources` reads three shapes from one value

| Value | Read as |
|---|---|
| `https://host/main.cvd` | an exact source, fetched as given |
| `https://host/db/` | a mirror base (the trailing slash makes it one), expanded to `<base>/{main,daily,bytecode}.cvd` |
| `/etc/exav/sources` | a file of the above, one per line (`#` comments allowed), or a `freshclam.conf` |

Anything that is not an `http(s)` URL is a path. From a `freshclam.conf`, exav
reads the source directives (`DatabaseMirror`/`PrivateMirror`,
`DatabaseCustomURL`) and warns about every line it ignores, including
`DatabaseDirectory`, which is `--sig-dir`.

Every source is fetched the same way, over plain HTTPS with no signature
verification: point it at a mirror you trust, or use `freshclam` / `cvd` and let
exav hot-reload the directory. A source named without `--auto-update` is
reported.

The `--db-url` re-check defaults to 300 seconds because it is a conditional
`HEAD` that transfers nothing when the database has not changed.

## Scan limits

Sizes accept `K`/`M`/`G`/`T` suffixes (binary: `45M` is 45 MiB). On a limit,
`0` and `off` both mean no limit. A period (how often something happens, such
as `--update-interval-secs`) refuses `0`, which would read as "always"; only
`off` disables it. A few settings have no `off`, or give `0` its own meaning;
[Limits](/scanner/reference/limits/#0-and-off) lists them, and says which limit to
change. `--workers` takes a count or `threads`, and refuses `0`.

`--max-members`, `--max-object-bytes` and `--max-compression-ratio` also take a
value for one format: `--max-members 10000,ntfs=1000000`. An unknown name is
refused with the list of the names, and the plain value may be left out. The
members of a format with a value of its own are counted apart. The other two apply
while a file of that format is read, not to what another format inside it holds.

| Flag | exav default | `--clamav-compat` | Description |
|---|---|---|---|
| `--max-input-bytes <SIZE\|off>` | unlimited | `100M` | Largest top-level input taken. Past it the first bytes get the whole scan, and without a detection there the input is `LIMITS-EXCEEDED`. The same for a file, stdin and every daemon verb. |
| `--max-object-bytes <SIZE\|off[,FORMAT=SIZE]...>` | `256M` | unchanged | The most memory one object may take when held whole. A larger one gets the same scan through a block cache or spill file, except the checks that need it whole (PE structure and YARA's `pe`/`elf`/`dotnet` when its image, the headers and sections, is past the limit; containers read whole); if one of those applied, it is `LIMITS-EXCEEDED` unless something is found. Also what a reader of one format may hold whole (a xar table of contents, the index of an xz stream, a DMG run, a SquashFS or EROFS directory listing, an rpm header, the member a ZIP encryption probe decodes, the space searched for members a ZIP directory omits, the runs of one NTFS or ext file) and any image decode, except that the hash of an image (`fuzzy_img#`) may take twice it beside the object, for the pixels, their grey copy and the resize (512M at the default, as ClamAV); a quarter of it is the output of the script normaliser and of the emulator's pages, an eighth the emulator's dump, and half the image of an unpacked executable. Also, in proportion to it from their values at `256M`, with `off` lifting them: the backtracking stack of a PCRE subsignature, the sets of positions the body-signature verifier can still reach, a bytecode function's frame and what a bytecode program fills in one go, the room a document's text has beyond four times its size, a picture of a PDF read for its text, and in a drawing the entities, the items of one entity, one string and the warnings kept ([values](/scanner/reference/limits/)). Reaching one of these is `LIMITS-EXCEEDED`, naming this flag. |
| `--max-extracted-bytes <SIZE\|off>` | `1G` | `400M` | The most bytes of members that a format decodes into memory itself, added up over one scan and never released. A member handed over as a stream (ZIP, 7z, TAR, CAB, the stream codecs) is not counted: it is held up to `--max-object-bytes`, and a larger one is read in place or from a spill file. Lowered by `--max-process-bytes`. |
| `--max-bytecode-memory-bytes <SIZE\|off>` | `256M` | unchanged | What one run of a bytecode signature may hold: its `malloc`s, call frames and the globals it reads, and the most one buffer it extracts may take. A run that reaches it stops as incomplete. Lowered by `--max-process-bytes`. |
| `--max-list-items <N\|off>` | `1048576` | unchanged | Entries of one list of an office document read for its text (the cells of a table row, the comments of a sheet, the drawings of a slide), in a build with `text-office`. Grows with `--max-object-bytes` unless set. Further entries are left out and the file is `LIMITS-EXCEEDED` unless something is found. |
| `--object-cache-bytes <SIZE>` | `32M` | unchanged | Memory of the block cache of an object read in place (a file past `--max-object-bytes`, a spilled member or view, an `http(s)://` input), for each such object being scanned, and as much again at most for the executable candidates that carving holds for a check, for the hits a sweep sets aside until it ends and for the state tables of the YARA regexp searches that follow the read, and for the decoded units a virtual disk or DMG image keeps (a VMDK whose grains are over half of it is not read). At least two blocks. A cache that holds the whole object reads it once from the source; a smaller one keeps all but two blocks from one pass to the next. Lowered by `--max-process-bytes` to an eighth of a scan's memory. [How the cache works](/scanner/concepts/streaming-memory/#the-block-cache). |
| `--object-cache-block-bytes <SIZE>` | `1M` | unchanged | One block of that cache: what it reads from the object at a time, and over HTTP what a request away from the previous one fetches. Larger means fewer requests for scattered reads and more bytes moved by each. |
| `--http-request-bytes <SIZE>` | `8M` | unchanged | Over HTTP, the most one range request fetches. A read that goes on from the last request asks for twice as much each time, from one block up to this. Held in memory while read. Lowered by `--max-process-bytes` to an eighth of a scan's memory. |
| `--http-timeout-secs <SECS\|off>` | `120` | unchanged | Over HTTP, the most one request may take, from connecting to the last byte of its body. A server that does not answer range requests sends the object in one request, which this bounds too. |
| `--http-max-redirects <N\|off>` | `10` | unchanged | Over HTTP, the redirects followed to reach the object. `0` follows none, `off` any number. A redirect to another scheme is never followed. |
| `--http-redirect-private` | off | unchanged | Over HTTP, follow a redirect to a host with a loopback, private, link-local, shared-address or unspecified address (an IPv6 address that carries one included). The URL given may be one; where a redirect leads is the server's choice, so it is refused unless this is set. The addresses are filtered where each connection is made. |
| `--http-spill` | off | unchanged | Over HTTP, download an object past `--max-object-bytes` once into a spill file and scan it from there: one transfer in place of one for each pass, paid in disk up to `--max-spill-bytes`. An object that does not fit, or is past `--max-input-bytes`, is read by range requests. |
| `--max-matcher-bytes <SIZE\|off>` | `10G` | unchanged | Bytes fed to the matcher across one top-level file, and the bytes a member with no spill file is decoded again for: a CPU bound, not a memory one. `clamscan`'s `--max-scansize`. |
| `--max-hole-bytes <SIZE\|off>` | `10G` | unchanged | Bytes of holes of sparse files in a filesystem image fed to the matcher as zeros across one top-level file, counted here instead of toward `--max-matcher-bytes`, so a large sparse file does not end the walk of the rest of the volume. A CPU bound. |
| `--max-pcre-bytes <SIZE\|off>` | unlimited | `100M` | The largest object PCRE subsignatures run on; on a larger one they do not match, and the scan is reported incomplete (under `--clamav-compat` it is not, as with `clamscan`). Per object, so a small member of a large archive is still matched. A CPU bound: an object is matched without being copied. `clamscan`'s `--pcre-max-filesize`. |
| `--max-regex-steps <N\|off>` | `2000000` | unchanged | The most steps per MiB of the object that one search may make in a regex engine that a crafted pattern or object can make take long: a PCRE subsignature that uses lookaround or a back reference, and a YARA regexp. A search is the work of one subsignature or pattern on one object; the object's whole size counts, and an object under 50 MiB counts as 50 MiB (100 million steps by default). A backtrack of a PCRE is a step, and so is each 32 bytes that a part of it handed to the linear engine, or a back reference, reads; a YARA regexp makes a step for each 32 bytes its searches read. A search that reaches the limit stops, the matches found before it still count, and the scan is `LIMITS-EXCEEDED` unless something is found. A CPU bound. |
| `--max-yara-steps <N\|off>` | `20000000` | unchanged | The most steps the conditions of the YARA rules may take in one scan, all the rules together. A `hash` or `math` call also costs one step per KiB it reads. A rule's range loop takes its bounds from the rule, not from the object. A condition that runs out does not match, nor do those after it, and the scan is `LIMITS-EXCEEDED` unless something is found. A CPU bound. `off` or `0` means no limit. |
| `--max-matcher-steps <N\|off>` | `2000000` | unchanged | Steps the verifier of body signatures with wildcards and gaps may take, per MiB of the object it searches; an object under 256 MiB counts as 256 MiB (512 million steps by default). One group of signatures sharing an anchor (a common x86 function start, say) may take a 32nd of that, so it cannot spend what the others need. Past either the search stops, the matches found before still count, and the scan is `LIMITS-EXCEEDED` unless something is found. A CPU bound that grows with the object, as its anchor hits do. |
| `--min-scan-bytes <SIZE>` | `6` | unchanged | The smallest object scanned. A smaller file or member, at any depth, is neither matched nor unpacked and counts as clean, as ClamAV scans no object under 6 bytes. `0` scans every object. |
| `--max-pe-emulation-steps <N\|off>` | `1000000000` | unchanged | Instructions the PE unpacking emulator may run across one top-level file, summed over every packed executable in it. Reaching it is `LIMITS-EXCEEDED`. |
| `--max-pe-stub-steps <N\|off>` | `1000000000` | unchanged | Instructions the PE unpacking emulator may run for one packed executable. Reaching it is `LIMITS-EXCEEDED`; the image the stub rebuilt so far is still scanned. |
| `--max-pe-idle-steps <N\|off>` | `64000000` | unchanged | Instructions a packed executable's stub may run without writing a page it has not written before. A stub that goes that long is looping on nothing, and the run stops there. That is a limit reached (`LIMITS-EXCEEDED` unless something is found) unless the stub had written every page of the sections it was filling. |
| `--max-unpack-depth <N>` | `16` | `17` | Maximum nesting depth for recursive unpacking. `0` opens no container: each file is scanned as it stands, and an archive is reported with its members not scanned. Messages attached to messages count too, and so do multiparts nested in a message. A JPEG, TIFF or camera RAW file at the limit is a limit only when it stores a picture (a thumbnail, a preview, another page); one that stores none has nothing left unread. No `off`, since each level costs stack. |
| `--max-members <N\|off[,FORMAT=N]...>` | `100000` | `10000` | Maximum members visited across the whole recursive walk. Higher than ClamAV's because exav descends into nested archives ClamAV does not, so it counts more objects for the same file. Also the entries an ARC, ZOO, InstallShield Z or WIM image is walked through. |
| `--max-compression-ratio <N\|off[,FORMAT=N]...>` | `1000` | unchanged | A member that decodes to more than N times its size in its container, once it is past `--max-object-bytes`, is left out. The other members of the container are still scanned, and the file is `LIMITS-EXCEEDED` unless something is found. Below `--max-object-bytes` a member is held in memory and the memory limits bound it, so with `--max-object-bytes off` the ratio never acts. |
| `--max-carved-executables <N\|off>` | `16` | unchanged | The most PE, ELF or Mach-O images [carving](/scanner/reference/formats/#found-inside-other-files) takes from one object, of each kind. A further one is left out and the file is `LIMITS-EXCEEDED` unless something is found. |
| `--max-carved-archives <N\|off>` | `32` | unchanged | The most archives carving takes from one object. A ZIP signature with nothing to read behind it does not count. A further one is left out and the file is `LIMITS-EXCEEDED` unless something is found. |
| `--max-base64-payloads <N\|off>` | `8` | unchanged | The most executables or archives [decoded from the base64 runs](/scanner/reference/formats/#found-inside-other-files) of one text. A further one is left out and the file is `LIMITS-EXCEEDED` unless something is found. |
| `--max-base64-runs <N\|off>` | `64` | unchanged | The most base64 runs of one text that start like an executable or an archive and are decoded to see. A further one is left out and the file is `LIMITS-EXCEEDED` unless something is found. |
| `--max-page-assets <N\|off>` | `256` | unchanged | The most base64 assets (`data:` URIs, inline images) decoded from one page of HTML or flat-XML Office, and the most Script Encoder scripts decoded from one text. A further one is left out and the object is `LIMITS-EXCEEDED` unless something is found. |
| `--max-page-links <N\|off>` | `4096` | unchanged | The most links whose label differs from their target kept from one document (a page, a PDF, an Office file) for the phishing check. With that check on, a further one is dropped and the object is `LIMITS-EXCEEDED` unless something is found. It is also the most links of a document looked up in the phishing allow-list (`.wdb`), one lookup for each link that would otherwise be reported. |
| `--max-bytecode-steps <N\|off>` | `1000000000` | unchanged | The most instructions one run of a bytecode signature may execute. A run that reaches it stops as incomplete (the signature is not evaluated) and the object is `LIMITS-EXCEEDED` unless something is found. |
| `--max-kdf-rounds <N\|off>` | `4194304` | unchanged | The password derivation work one scan may spend, in PBKDF2 iterations (RAR 5 and disk images; a 7z or RAR 3 derivation counts a sixteenth of its rounds; AES ZIP and ARJ GOST members count too). A derivation past it is not made: the member is still reported encrypted (`--alert-encrypted` treats it as one), with a reason saying the passwords were not all tried and naming the flag, and the scan is `LIMITS-EXCEEDED` unless something is found. RAR 5 archives written with the default count use 32768 of it for each password tried, so the default allows 128. |

What a scan holds in total is `--max-extracted-bytes`: 1 GiB (400M under
`--clamav-compat`), `off` or `0` for no limit. `--max-process-bytes` lowers it,
and so does the daemon's worker pool, to what fits the memory a scan gets (see
[Limits](/scanner/reference/limits/)); a value above what fits is lowered, not
raised.

Each bound has one spelling. `clamscan`'s names (`--max-filesize`,
`--max-scansize`, `--max-files`) are refused, with an error naming the exav flag.
The mapping is in the [ClamAV flag matrix](/scanner/reference/clamav-flag-matrix/).

### Buffering a stream (spill)

Container-aware scanning needs to seek (a ZIP's directory is at its end), so
every stream (`INSTREAM`/`EXINSTREAM`, stdin, an ICAP or HTTP body) is held before it is
scanned: small ones in RAM, larger ones in a temp file. A local scan spills too:
an archive member that decodes past `--max-object-bytes` goes to a temp file
under the same budgets, and past them (or with `--spill-dir off`) is
[decoded again](/scanner/concepts/streaming-memory/#decoded-again) where a read
needs it. These bound that, on every surface. When stdin goes
on past what exav reads of it beyond `--max-input-bytes`, the size in its
`LIMITS-EXCEEDED` reason is a floor (`file size at least N`).

| Flag | Default | Description |
|---|---|---|
| `--spill-dir <DIR\|off>` | platform temp dir (`$TMPDIR`) | Where the temp files go, or `off` to never write one. Use a filesystem with room, and one you are willing to see fill up. |
| `--spill-threshold-bytes <SIZE>` | `16M` | Bytes held in RAM before an object spills; `0` spills every object at once. This bounds a listener's memory: a connection costs this much whatever the object weighs. A size, not a limit, so it has no `off`. |
| `--max-spill-bytes <SIZE\|off>` | `2G` | The most temp space one object may occupy (clamd's `StreamMaxLength`). An archive member past it is decoded again, not cut. |
| `--max-total-spill-bytes <SIZE\|off>` | `8G` | The most temp space every in-flight object may occupy together within one process. Under the worker pool each worker, the clamd front and the child of each ICAP or HTTP address count separately; the fronts hold the uploads. An archive member that does not fit is decoded again. |
| `--max-request-files <N\|off>` | `1024` | The most files one `EXINSTREAM MULTI` request may carry; a request with more is answered with an error and none of its files is scanned. Its files share `--spill-threshold-bytes` of memory and the rest spills (see [the clamd protocol](/scanner/guides/daemon/)). |

A per-object cap does not bound the total: a hundred connections at `2G` each is
200 GB, and filling the temp filesystem takes down everything else on it. Size
`--max-total-spill-bytes` against the free space on `--spill-dir`.

The sizes must nest (RAM inside one object inside the process), and exav refuses
to start otherwise. An object past a budget has what was held scanned, and is
`LIMITS-EXCEEDED` unless that finds something: answered rather than dropped.

#### Turning it off

```sh
exav --listen icap://0.0.0.0:1344 --spill-dir off --spill-threshold-bytes 64M
```

Nothing is written to disk: `--spill-threshold-bytes` becomes the most of an
object exav holds, and anything larger has that much scanned and is
`LIMITS-EXCEEDED` unless it finds something. Inside a scan, an archive member
that decodes past `--max-object-bytes` is not cut: it is decoded again from its
start for each read that goes back, and what is decoded again counts toward
`--max-matcher-bytes`, past which the file is `LIMITS-EXCEEDED` unless something
is found. Use it for a read-only root filesystem or a container with no
writable temp directory, and budget memory as threshold times concurrent scans. It is spelled `--spill-dir off` rather than a
`0`, because `0` on the `--max-` flags means "no ceiling"; combining
`--spill-dir off` with either `--max-*-spill-bytes` flag is refused.

## Detection

| Flag | Default | Description |
|---|---|---|
| `--detect <LIST>` | `none` | Heuristic detectors to switch on, on top of the signature database: `none`, `all`, or a comma-separated list of `exav-heuristics`, `macros`, `broken`, `broken-media`, `partition-intersection`, `phishing`, `packed`, `pua`. |
| `--no-detect <LIST>` | none | Detectors to leave off, subtracted from `--detect` (for `--detect all` minus a noisy one). |
| `--decode <LIST>` | `all` | Encodings to recover a payload from before scanning: `all`, `none`, or a list; today the list is `base64`. On by default, unlike `--detect`, because a carrier hiding its payload is the ordinary case. `--clamav-compat` sets `none`. |
| `--no-decode <LIST>` | none | Encodings to leave alone, subtracted from `--decode`. |
| `--qr` | off | Read the [QR codes](/scanner/reference/formats/#qr-codes) in images, every frame of an animation and every picture a file stores (a thumbnail, a preview, a page): each payload is matched as text, and a link in one is judged by `--detect phishing`. It [slows a scan down](/scanner/reference/limits/#what-qr-costs), most of all for documents. A build with the `text-pdf` [feature](/scanner/reference/feature-flags/) also draws each page of a PDF and each layout of a DWG or DXF file and searches it whole; one with the `office-draw` feature does the same for the pages, sheets and slides of Office files. The Docker image has both, and a default build has neither. What it cannot examine of them (an encrypted PDF that no password tried opens, a PDF it cannot open, page content it cannot read, a page past a limit, a soft mask or a shading over what may be a code, Type 3 glyphs or tiling patterns drawn inside each other more than 16 deep, an inline picture whose filter is not decoded) makes the scan `PARTIAL`, as does what an animation or a JBIG2 file holds past its first picture, and, in a build without `text-pdf`, an inline image of a PDF. The `qr` feature is a default; a build made without it refuses the flag. Off under `--clamav-compat`. |
| `--max-qr-pixels <N\|off>` | `50000000` | Pixels an image may have for `--qr` to read it; a larger one makes the scan `PARTIAL`. `off` or `0`: no limit. |
| `--max-qr-millis <MS\|off>` | `5000` | Milliseconds `--qr` may spend on one frame of an image (a picture has one; each frame of an animation or an icon file has its own time); a reading cut short makes the scan `PARTIAL`. `off` or `0`: no limit. |
| `--max-qr-codes <N\|off>` | `64` | QR codes `--qr` may read in one image; an image with more makes the scan `PARTIAL`. `off` or `0`: all. |
| `--max-qr-finders <N\|off>` | `1000` | Finder patterns `--qr` may find in one image; an image with more makes the scan `PARTIAL`. `off` or `0`: all. Also `EXAV_MAX_QR_FINDERS`. |
| `--max-qr-grids <N\|off>` | `256` | Groups of three finder patterns `--qr` may try as a QR code in one image; an image with more makes the scan `PARTIAL`. `off` or `0`: all. Also `EXAV_MAX_QR_GRIDS`. |
| `--max-qr-frames <N\|off>` | `64` | Frames or entries `--qr` may read from one image file that holds several (a GIF, an animated PNG or WebP, an ICO), each under the limits above; a file with more makes the scan `PARTIAL`. `off` or `0`: all. Also `EXAV_MAX_QR_FRAMES`. |
| `--max-qr-draw-ops <N\|off>` | `2000000` | Shapes (each polygon a shape is made of counts) `--qr` may keep of one page of a PDF, or one layout of a DWG or DXF, it reads for the codes drawn there; a page with more makes the scan `PARTIAL`. `off` or `0`: all. Also `EXAV_MAX_QR_DRAW_OPS`. |
| `--max-qr-pages <N\|off>` | `32` | Pages of one PDF or Office file, or layouts of one DWG or DXF, that `--qr` draws and reads; a file with more makes the scan `PARTIAL`. `off` or `0`: all. Also `EXAV_MAX_QR_PAGES`. |
| `--max-qr-grid-cells <N\|off>` | `4000000` | Cells (squares of one module's size) of the grid a drawn code is read in; a larger one makes the scan `PARTIAL`. `off` or `0`: any. Also `EXAV_MAX_QR_GRID_CELLS`. |
| `--passwords <PW>` | none | Password to try on encrypted archive members. Repeatable (comma-separated in the environment), tried in order, together with any `.pwdb` databases. A password containing a comma goes in `--passwords-from`. |
| `--passwords-from <FILE>` | none | Read passwords from a file, one per line, after `--passwords`. Lines are kept verbatim apart from the line ending. The contents stay out of process listings, though the path does not; `chmod 0600` it. |
| `--dlp-credit-cards <N>` | off | Alert `Heuristics.Structured.CreditCardNumber` on a textual file holding N or more valid credit-card numbers (N at least 1). Needs the `dlp` feature. |
| `--dlp-ssns <N>` | off | Alert `Heuristics.Structured.SSN` on N or more valid US Social Security numbers (N at least 1). Needs the `dlp` feature. |

A decoder is not an unpacker: an unpacker opens a container the file declares
itself to be; a decoder finds a payload the carrier does not announce, such as a
PE base64'd into a PowerShell one-liner. `--decode` and `--no-decode` compose by
subtraction. The `--dlp-` flags detect data leaks rather than malware, which is
why they are not `--detect` values.

### What an unscannable object becomes

| Flag | Default | Description |
|---|---|---|
| `--partial-as <STATUS>` | `partial` (`ok` under `--clamav-compat`) | What an object exav could not fully examine is reported as. |

`--detect` says what to look for; `--partial-as` says what happens to an object
exav could not fully examine. The value is the status it reports as, and each
status has one exit code:

| Value | Status | Exit | Effect |
|---|---|---|---|
| `partial` *(default)* | `PARTIAL` | 3 | The verdict stands, under its category. A clamd `ERROR` reply, an ICAP block, an HTTP `422`. |
| `ok` | `OK` | 0 | Deliver it as clean. An ICAP `204`, an HTTP `200`. |
| `found` | `FOUND` | 1 | Report it as a detection named `Heuristics.*`, what ClamAV's `--alert-exceeds-max` / `--alert-encrypted` produce. |
| `error` | `ERROR` | 2 | Report it as an operational failure, for a caller that does not want a fourth exit code. |

It also takes a per-category list, such as
`--partial-as password-protected=ok,limits-exceeded=found`, over
`limits-exceeded`, `unscannable` and `password-protected`.

`password-protected=found` is ClamAV's `--alert-encrypted`, and like it reports
encryption itself: any encrypted member is `Heuristics.Encrypted.Zip` (`.RAR`,
`.7Zip`, `.PDF`, `.OLE2`, or `.Archive` for other formats), including one exav
decrypted and one whose encryption flag is set over plain content. A detection
in decrypted content wins over it, and `--all-matches` reports both. The
`PASSWORD-PROTECTED` category itself is narrower: content no password opened, a
ZIP member marked encrypted over plain content included. An object with several
reasons goes by the strictest status among their categories.

`ok` is what ClamAV does for an encrypted archive and what `c-icap` does past
`MaxObjectSize`. exav does it only when asked: every such object is logged, and
the ICAP listener announces the policy at startup. `--clamav-compat` implies
`--partial-as ok`; an explicit value still wins.

`ok` is for a caller that cannot handle `PARTIAL`, and is not recommended
otherwise: an unread file passes as clean, and a run that `--max-scan-secs`
ends exits 0 with files it never opened. Without the preset:

```sh
exav --partial-as ok /data
```

It is refused with `--connect`: the policy belongs to whatever scans, and a client
only sees the reply the daemon decided. On the clamd wire `partial` and `error`
are both an `ERROR` reply, since a `clamdscan` reads any other word as `OK`; they
differ only in the exit code of an exav client.

## Output

| Flag | Description |
|---|---|
| `-v`, `--verbose` | Print informational findings: the detected type, and under `--detect exav-heuristics` the imphash (the value of `.imp` signatures), the pe-imphash (the usual import hash, the value of `imphash:` lines), section entropy and static score. A daemon reply carries only a verdict, so in client mode it names the daemon that answered and the command sent per target instead. |
| `--quiet` | Print only detections, `PARTIAL` results and errors: no per-file `OK` lines, no summary. |
| `--json` | Newline-delimited JSON, one object per input, then a summary object. |
| `--all-matches` | Report every matching signature, not just the first. |

## Finding where the CPU went

A listener keeps no per-file output, so it keeps its own counters:

| Flag | Default | Description |
|---|---|---|
| `--profile` | off | Measure where scan time goes, per matcher. Scanning files, it replaces the output with a CSV row per file, so it is refused with `--json` and `--all-matches`; on a listener the numbers accumulate and come back as `MATCHERSTATS`. Off by default because it times every matcher call. |
| `--slow-scan-secs <SECS\|off>` | `10` | Log any scan taking longer, naming the object and (with `--profile`) where the time went. |
| `--metrics-secs <SECS\|off>` | `300` | Seconds between the scan-totals lines the daemon writes to its log, labelled `daemon`: one set per interval for every listener (under the worker pool, the pool's totals). Silent while nothing is scanned. |

Scan counts, bytes and wall time are always collected (one clock read per scan);
only the per-matcher breakdown is opt-in. Three ways to read them:

**On demand**, over the clamd protocol (what `clamdtop` polls):

```console
$ printf 'zSTATS\0' | nc 127.0.0.1 3310
…
SCANSTATS: scans 3 bytes 20135159 scan-seconds 5.435 mean-ms 1811.617
  slowest-ms 5382.013 throughput-MBps 3.7 in-flight 0 slow 0 infected 1 partial 0
  waiting 0 refused 0 clamd-refused 0 http-refused 0
MATCHERSTATS: engine=2278.692ms/7calls/60405341b normalize=566.013ms/4calls/40270182b
END
```

**In the log**, every `--metrics-secs`, as `exav: daemon: SCANSTATS: ...` and
the matchers' line. A deployment with no clamd address has no port to ask `STATS` on,
so for a container `docker logs` is the answer, or a `--listen-health http://…`
address's `/metrics`.

**Per slow object:**

```
exav: slow scan: 5.295s for 20000000 bytes of /data/big.bin [engine 2253.1ms, normalize 596.4ms]
```

Under the worker pool every process shares the counters, so a `STATS` reply from
any worker, and the lines the supervisor writes to the log, are the pool's
totals.

## Serving and connecting

`--listen` accepts connections and `--connect` makes one; paths with neither scan
locally. See the [daemon guide](/scanner/guides/daemon/) and
[One binary, three roles](/scanner/guides/migrating-from-clamav/#one-binary-three-roles).

Both take the same address grammar, with the protocol in the value:

```
clamd://0.0.0.0:3310         the clamd protocol over TCP
clamd:///var/run/exav.sock   the clamd protocol over a Unix socket
icap://0.0.0.0:1344          ICAP (RFC 3507), for a proxy's adaptation hook
icap://0.0.0.0:1344/avscan   ICAP answering on that service only
http://127.0.0.1:8080        HTTP, for an application or a gateway
http:///run/exav/http.sock   HTTP over a Unix socket
0.0.0.0:3310                 no scheme: clamd
/var/run/exav.sock           no scheme, a path: clamd over a Unix socket
```

A leading `/` is a socket path; anything else is `host:port`, optionally followed
by `/<service>` for ICAP. A TCP address without a port is refused. Nothing
listens without `--listen`.

An `http://` address takes `max-connections` (default `100`), `idle-secs`
(`120`), `request-secs`, `reply-secs`, `queue-secs` and, on a Unix socket,
`mode`; `session-secs` is refused. Its connections carry one request each, and a
connection past `max-connections` is answered `503`. It has no password: see
the [HTTP guide](/scanner/guides/http/).

### What belongs to one listener

Settings of one listener go on its address: an ICAP service is the URL path, the
rest a `?key=value` tail.

| On the address | Default | Meaning |
|---|---|---|
| `/avscan` *(the path)* | `avscan`, `srv_clamav`, `virus_scan` | The ICAP service to answer on. Naming one replaces the default set. |
| `?service=a&service=b` | none | Several ICAP services. Repeat the key; a comma separates addresses, not names. |
| `?mode=660` | `0600` | Permission bits for a Unix socket. Every user the mode admits can submit scans and read the verdicts. |
| `?max-connections=200` | `128` clamd, `100` ICAP | Concurrent connections this listener holds. Past it, a clamd connection waits `?queue-secs=` for one to close (see below); ICAP answers it `503` with `Connection: close`, logged and counted. |
| `?idle-secs=120` | `120` clamd, `600` ICAP | The most seconds a connection waits for its client before it is closed, sending or taking a byte. clamd: each read (its first command, the next command of a session, the next `INSTREAM` chunk) and each write of a reply, clamd's `ReadTimeout`. ICAP: between requests or inside one, c-icap's `KeepAliveTimeout`. A client cut while it does not read its reply is logged. A `--listen-health` address: the whole connection (`5`). At least 1, no `off`. |
| `?request-secs=600` | `600` | The most seconds one clamd command or ICAP request may take to arrive in full, from its first byte to the end of its `INSTREAM` data or request body. A client past it is answered (`COMMAND READ TIMED OUT` on clamd, `408` on ICAP), disconnected and logged. `?idle-secs=` still bounds each read inside it, and the wait for a command's first byte is not counted. `0` or `off` for no limit. |
| `?session-secs=3600` | none | The most seconds a connection stays open, counted from accept. Once it has passed, no new clamd command (a single command, or the next one of an `IDSESSION`) and no new ICAP request is read, and the connection is closed without a reply or a log line. A command or request whose first byte arrived before is read, run and answered normally, under its own bounds (`?idle-secs=`, `?request-secs=`). At least 1; leave it out for no limit. |
| `?reply-secs=60` | none | The most seconds the writes of one reply may wait for the client, added up: everything written for one clamd command (every line of a `CONTSCAN` or `MULTISCAN`), or for one ICAP request (its `100 Continue` and its answer). Only time blocked in a write counts. Past it the connection is closed and logged, as for a write past `?idle-secs=`. At least 1; leave it out for no limit. |
| `?max-requests=100` | `100` | ICAP: requests served on one connection before it is closed, c-icap's `MaxKeepAliveRequests`. `0` or `off` never closes it for that. |
| `?queue-secs=30` | `30` | The most seconds a scan waits its turn; `0` or `off` waits as long as it takes. A wait that runs out is logged and counted. ICAP: a request waits for a scan worker when every one is busy, then is answered `503` and its connection stays open. clamd: a command waits for a worker the same way, then is answered with an `ERROR` line (JSON for the `EX…` verbs) and the session goes on. A clamd connection past `?max-connections=` waits for one to close, then gets the line `daemon full: … ERROR`, ended by a newline, and is closed; at most `max-connections` wait, and later ones stay in the listen queue until a place to wait in is free, their time counted from then. The wait for a worker exists under the worker pool only. |
| `?max-header-bytes=64K` | `64K` | ICAP: the largest ICAP head plus encapsulated HTTP headers of one request. At least `1K`, no `off`: it is what stops a client that sends header bytes forever. |
| `?preview-bytes=4096` | `4096` | ICAP: bytes of a body a client sends before pausing for `100 Continue` (the `Preview` header of the `OPTIONS` answer). `0` previews the headers only; `off` leaves the header out, so clients send whole bodies. |
| `?transfer-preview=off` | `*` | ICAP: `*` sends `Transfer-Preview: *`, asking for a preview of every object; `off` leaves the header out, so RFC 3507 clients send every object whole. Nothing else: exav sends no other `Transfer-*` header, and RFC 3507 asks that one of them hold `*`. |
| `?options-ttl-secs=3600` | `3600` | ICAP: seconds a client may keep the `OPTIONS` answer (`Options-TTL`). `0` asks it to re-ask every time; `off` leaves the header out, which RFC 3507 reads as never expiring. |
| `?infection-header=detections` | `blocks` | ICAP: which blocks carry c-icap's `X-Infection-Found`: `blocks` (every one; a `PARTIAL` verdict under `Heuristics.Exav.*`) or `detections` (a signature match only). The default keeps a client that reads only that header from taking a block for clean. |

```sh
exav --listen 'clamd:///run/exav.sock?mode=660' \
     --listen 'icap://0.0.0.0:1344/avscan?max-connections=200'
```

Each option is refused where it cannot apply (a path or an option marked ICAP
on a `clamd://` address, a mode on a `host:port`, any of them on `--connect`),
and an unknown option is an error. `max-connections` counts the connections of
each address. ICAP also advertises it as `Max-Connections`. Under the worker
pool it does not bound how many scans run at once: `--workers` does.
A `--listen-health` address reads `?max-connections=`, `?idle-secs=` and
`?mode=`, and refuses the other options.

A flag below that is refused without the listener it needs is refused on the
command line only: set by its variable alone, it is ignored with a warning on
stderr, so an image that sets it for its daemon can still run a one-shot scan
(see [Precedence](/scanner/reference/configuration/#precedence)).

| Flag | Default | Description |
|---|---|---|
| `--listen <ADDR>` | none | Serve on this address. Repeatable (comma-separated in the environment); a protocol can be given several addresses. |
| `--listen-health <ADDR>` | none | Also answer "are you there?" on this address, and scan nothing (an `http://` address also serves `/metrics`). Repeatable (comma-separated in the environment). Needs `--listen`. See [Health listener](#health-listener). |
| `--connect <ADDR>` | none | Scan by handing each file to a daemon already running there, instead of loading a database. Files go over the clamd protocol, so give the daemon's clamd address; only `--ping` takes an `icap://` or `http://` one. Listener options (`?mode=`, `?idle-secs=` and the others above) are refused here. |
| `--send-as <WHAT>` | `path` | What a `--connect` client hands the daemon: `path`, `contents` or `fd`. |
| `--ping` | off | Ask a daemon whether it is answering, and exit `0` or `2`. Probes `--connect` when given, otherwise the listener this configuration would serve (so a container health check needs no address of its own), with `PING` on clamd, `OPTIONS` on ICAP and `GET /api/v1.0/version` on HTTP. One probe; retrying is up to the caller. |
| `--workers <N\|threads>` | CPU cores for a listener, `1` for a folder | Worker model of the scan listeners, clamd, ICAP and HTTP (Unix): a count runs a prefork pool, which scans for all of them, and `threads` runs the listeners in one process. In a one-shot run, how many files are scanned at once: the output and the exit code are those of one, `--max-process-bytes` counts for each, and `threads` is refused. `0` is refused. |
| `--max-scan-secs <SECS\|off>` | `120` in the pool, unset otherwise | Unix. Per job in the pool (wall clock, plus CPU time via `RLIMIT_CPU`): a job past it is answered `LIMITS-EXCEEDED` and its worker replaced. The clock starts when a worker takes the job. A clamd command and its data, and an ICAP or HTTP object, are received first, so the time a client takes to send them does not count (`?request-secs=` bounds it); neither does the wait for a free worker. In a one-shot run it bounds the whole run, which exits 1 if it found something, else 2 on an error, else as `--partial-as` says (3 by default). A folder scan of several files at once (`--workers`) first prints the results that are done and [names the files not scanned](/scanner/reference/verdicts/). Refused under `--workers threads`, which can only stop the whole daemon. |
| `--max-process-bytes <SIZE\|off>` | `2G` in the pool (lowered to what the host can back), unset otherwise | Unix. The memory a scan may use, as an address-space cap (`RLIMIT_AS`): per worker in the pool, the whole process in a one-shot run or under `--workers threads`. What a scan holds is kept inside it, with room for matching copies, so a scan reports a limit rather than being killed. In the pool the same size also bounds what the clamd front holds in memory of the uploads being received, over all its connections: past it they spill to disk, or are `LIMITS-EXCEEDED` with `--spill-dir off`. See [Limits](/scanner/reference/limits/#the-kernel-backstops) and [sizing a server](/scanner/guides/sizing/). |
| `--max-jobs-per-worker <N\|off>` | `1000` | Prefork only: recycle a worker after this many jobs (a clamd command that scans, or one ICAP or HTTP scan); `0` or `off` never does. |
| `--allow-shutdown` | off | Honour the clamd `SHUTDOWN` command, letting any client that can reach the daemon stop it. Refused without a `clamd://` listener. |
| `--thumbnail` | off | Offer thumbnails: `EXINSTREAM THUMBNAIL=N\|WxH` and `EXTHUMBNAIL N\|WxH` on clamd, `?thumbnail_size=` on `/api/v1.0/scan` and `/api/v1.0/thumbnail` on HTTP. Needs the worker pool and a build with `--features thumbnail`. Never drawn for a detection. |
| `--max-thumbnail-secs` | `10` | The time one drawing may take; past it the reason is `timeout`. `off` for none. |
| `--max-thumbnail-edge` | `512` | The longest side of a thumbnail; a larger box is reduced. `off` for none. |
| `--max-thumbnail-bytes` | `512M` | The address space a drawing may add to its worker, and the largest object drawn. `off` for none. |
| `--max-thumbnail-pixels` | `50000000` | The pixels of a picture decoded for drawing. `off` for none. |
| `--thumbnail-fonts` | none | Folders of fonts for thumbnails, beside the built-in ones. |
| `--allow-reload <on\|off>` | `on` | Honour the clamd `RELOAD` command; off, it is answered `COMMAND UNAVAILABLE`, as clamd does with `EnableReloadCommand no`. A signal, the watch on the database and the updater reload either way. Refused without a `clamd://` listener. |
| `--allow-http-scan` | off | Fetch `http(s)://` scan targets (`exav URL` one-shot, the daemon's `SCANURL`). Needs an `http-scan` build. |
| `--shutdown-wait-secs <SECS\|off>` | `8` | Unix. The longest a [stopping daemon](/scanner/guides/daemon/#stopping) waits for what it is serving; `0` or `off` does not wait. Refused without a `clamd://`, `icap://` or `http://` listener. |

`SHUTDOWN` is off by default because a scanner that is not running reports
nothing, and a pipeline that reads no answer as "fine" passes everything.

Naming several protocols serves them all over one loaded database, and under the
worker pool by the same workers:

```sh
exav --listen clamd://0.0.0.0:3310 --listen icap://0.0.0.0:1344 \
     --listen http://127.0.0.1:8080
```

A protocol can be named more than once: a Unix socket and a TCP port for
clamd, as `clamd.conf`'s `LocalSocket` with `TCPSocket`, or two ICAP ports with
their own services. Each address is served with the options on it, and the
same socket given twice (the same `host:port`, or one path spelled two ways) is
refused. Under the worker pool the connections are held by child processes, one
for all the clamd addresses and one for each ICAP or HTTP address, which hand each scan
to a worker over a private socket (see the
[daemon guide](/scanner/guides/daemon/#worker-pool-and-per-job-limits)).

### Health listener

Under the worker pool, a `PING` to the clamd listener is answered without a
worker, but a scan waits for a free one, and the listener holds no more than
`?max-connections=`. `--listen-health` opens an address of its own that does no
scanning and no upload, and answers in the protocol of its scheme
(it can be repeated, one address each; the same socket twice, or one also
given to `--listen`, is refused):

```sh
exav --listen clamd://0.0.0.0:3310 --listen-health clamd://127.0.0.1:3311
exav --listen icap://0.0.0.0:1344  --listen-health icap://127.0.0.1:1345
exav --listen clamd://0.0.0.0:3310 --listen-health http://0.0.0.0:9090
```

| Scheme | Answers | Refuses |
|---|---|---|
| `clamd://` | `PING` (`PONG`), `VERSION`, and `STATS` | every other command, with an error |
| `icap://` | `OPTIONS` | `REQMOD` and `RESPMOD`, with `405` |
| `http://` | `GET /healthz` (`ok`), `GET /readyz` (`ok`, or `503` once the daemon is [stopping](/scanner/guides/daemon/#stopping)) and `GET /metrics`, and `HEAD` of each | any other path with `404`, any other method with `405` |

`STATS` is the pool's: the counters are kept in memory every process of the pool
shares, so the health listener, the scan listener and a `clamdtop` pointed at
either report the same totals. Without the pool (`--workers threads`) there is
one process and the totals are its own.

On `--listen-health`, an `http://` address takes a `host:port` (no Unix socket,
no path, no `service=`); on `--listen` it is the [HTTP
server](/scanner/guides/http/). `/healthz` answers as long as the
health listener does, like a `PING`, so it serves a Kubernetes `httpGet`
liveness probe. `/readyz` fails from the first stop signal, for a readiness
probe or a load balancer; `PING` and `OPTIONS` keep answering.
`/metrics` is the same counters as `STATS`, in the Prometheus text format
(version 0.0.4), for a scrape target. Nothing authenticates the listener: bind
it to a loopback or private address.

| Metric | Type | Meaning |
|---|---|---|
| `exav_scans_total` | counter | Scans finished. |
| `exav_scanned_bytes_total` | counter | Bytes of the objects scanned. |
| `exav_scan_seconds_total` | counter | Seconds spent scanning, summed over the scans; scans run side by side, so it can pass wall time. |
| `exav_scans_infected_total` | counter | Scans that found a match. |
| `exav_scans_partial_total` | counter | Scans that did not examine the whole object. |
| `exav_scans_slow_total` | counter | Scans slower than `--slow-scan-secs`. |
| `exav_scans_in_flight` | gauge | Scans running now. |
| `exav_scans_waiting` | gauge | Scans handed to the worker pool that no worker has taken yet. |
| `exav_icap_refused_total` | counter | ICAP requests answered `503`: no scan worker free within `?queue-secs=`, or a connection past `?max-connections=`. |
| `exav_clamd_refused_total` | counter | clamd connections turned away past `?max-connections=`, and commands no worker took, both after `?queue-secs=`. |
| `exav_http_refused_total` | counter | HTTP requests answered `503`: no scan worker free within `?queue-secs=`, or a connection past `?max-connections=`. |
| `exav_scan_slowest_seconds` | gauge | The longest scan since the daemon started. |
| `exav_workers_max` | gauge | The most scans the daemon runs at once. |
| `exav_matcher_seconds_total{matcher}` | counter | Seconds spent in a matcher. Only with `--profile`. |
| `exav_matcher_calls_total{matcher}` | counter | Calls of a matcher. Only with `--profile`. |
| `exav_matcher_bytes_total{matcher}` | counter | Bytes given to a matcher. Only with `--profile`. |

A scrape and a probe, for a daemon started with
`--listen-health http://0.0.0.0:9090`:

```yaml
scrape_configs:
  - job_name: exav
    static_configs:
      - targets: ["exav:9090"]
```

```yaml
livenessProbe:
  httpGet: { path: /healthz, port: 9090 }
```

The listeners are served by a child process of their own under the pool, and by
threads otherwise. Each connection is a thread, up to `?max-connections=` (64
by default), and a connection's requests must arrive within `?idle-secs=`
seconds of its opening (5 by default; a read already waiting may take as many
more). No address is
opened unless one is named. `exav --ping` probes the health listener when the
same configuration names one, so a container health check stays `exav --ping`.
The container image names one (`EXAV_LISTEN_HEALTH=clamd://127.0.0.1:3311`).

The health listener is bound after the database is loaded, so while a daemon
waits for signatures (`--startup-wait-secs`) or loads them, the connection is
refused and a probe fails, as one on the scan listener does. A daemon reloading
its database keeps answering.

### Socket permissions

The Unix socket is created `0600` (owner only); `?mode=` widens it, as
`LocalSocketMode` does in `clamd.conf`. The mode is octal, and a value that is
not a workable mode is refused. See
[Who may connect](/scanner/guides/daemon/#who-may-connect).

### Sending a file the daemon cannot open

`--connect` with paths makes exav a `clamdscan`-style client. By default it sends
paths, which the daemon opens itself; `--send-as` sends the file instead:

| Command | What goes over the socket |
|---|---|
| `exav --connect /run/exav.sock /data` | `SCAN <path>`: the daemon opens the file |
| `exav --connect /run/exav.sock --send-as fd /data` | `FILDES`: an open descriptor, over `SCM_RIGHTS` |
| `exav --connect /run/exav.sock --send-as contents /data` | `INSTREAM`: the bytes |
| `exav --connect scanner:3310 --send-as contents /data` | `INSTREAM`, the only one that crosses hosts |
| `cat file \| exav --connect /run/exav.sock -` | `INSTREAM`, reported as `stdin` |

`fd` is the cheapest (no copy) and needs a Unix socket; asking for it over TCP is
refused rather than falling back to the path. `contents` works anywhere. Both
send the parts of a split archive (byte-split, RAR or ZIP volumes) together
(`EXINSTREAM MULTI`) so the archive is scanned whole; by path, the same job is a
`CONTSCAN` of the directory.

A client walks a directory itself in every mode and sends one request per file,
so `--exclude`, `--exclude-dir`, `--include`, `--files-from` and `--no-recursive`
apply, and every request has one reply.

The daemon scans under the configuration it was started with, so a limit, a
`--detect` list or a `--passwords` pool given with `--connect` is refused rather
than silently dropped:

```sh
exav --connect /run/exav.sock --max-input-bytes 1M /data
# exav: --connect hands each file to the daemon, which scans it under the
#       configuration it was started with, so a client cannot apply
#       --max-input-bytes
```

A client keeps what it does itself: which paths, what is printed and where
(`--quiet`, `--verbose`, `--json`, `--log`, `--bell`, `--all-matches`,
`--send-as`). Variables are exempt: `EXAV_MAX_INPUT_BYTES` in an image that also
runs clients is a default for its daemon.

### ICAP server

An `icap://` address serves ICAP (RFC 3507) in place of a `c-icap` container;
see the [ICAP guide](/scanner/guides/icap/). Everything about it goes on the
address ([listener options](#what-belongs-to-one-listener)): its services, what
bounds its clients, and what its service answers (`?preview-bytes=`,
`?transfer-preview=`, `?options-ttl-secs=`, `?infection-header=`).

The seven `--icap-*` flags of 0.0.2 are keys of the address now:
`--icap-idle-secs`, `--icap-max-requests`, `--icap-max-header-bytes`,
`--icap-preview-bytes`, `--icap-transfer-preview`, `--icap-options-ttl-secs`
and `--icap-infection-header` became `?idle-secs=`, `?max-requests=`,
`?max-header-bytes=`, `?preview-bytes=`, `?transfer-preview=`,
`?options-ttl-secs=` and `?infection-header=`. Each flag, or its variable, stops
exav at start with a message naming the new spelling. `--icap-transfer-preview`
took any value; the key takes `*` or `off`.

There is no ICAP-specific size ceiling: the same `--max-input-bytes` and spill
budgets apply as for a clamd client, so a file gets the same verdict on either
port.

### HTTP server

An `http://` address takes a file as the body of a `POST` and answers with its
verdict in JSON, or with a picture of it; see the
[HTTP guide](/scanner/guides/http/). Its [options](#serving-and-connecting) go on
the address, and the limits are those of every other listener.

## ClamAV compatibility

`--clamav-compat` is a preset that makes exav answer like a stock ClamAV build,
for differential testing. It reduces detection on purpose, and says so on
stderr at startup. Do not run it in production. It changes:

| What | exav default | Under `--clamav-compat` | Own flag |
|---|---|---|---|
| Largest top-level input | no limit | 100M | `--max-input-bytes` |
| Nesting depth | 16 | 17 | `--max-unpack-depth` |
| Members per scan | 100000 | 10000 | `--max-members` |
| Payload decoders | `all` | `none` | `--decode` |
| What a partial object becomes | `partial` (exit 3) | `ok` (exit 0) | `--partial-as` |
| Total a scan holds | 1 GiB | 400M (ClamAV's scan size) | `--max-extracted-bytes` |
| Largest object held whole | 256M | 256M | `--max-object-bytes` |
| Largest object PCRE subsignatures run on | no limit | 100M (ClamAV's `PCREMaxFileSize`) | `--max-pcre-bytes` |
| Unpacking reach | every format exav handles | only the formats stock ClamAV unpacks | none |
| Images that are graphics (`Target:5`) and hashed for `fuzzy_img#` | PNG, GIF, JPEG, TIFF, BMP, WebP, ICO, PNM, QOI, DDS, farbfeld, HDR, JPEG 2000, JBIG2 | PNG, GIF, JPEG, TIFF, BMP, as `clamscan` | none |
| Name of a signature from an unofficial database | no suffix (`YARA.<rule>`) | `.UNOFFICIAL` suffix (`YARA.<rule>.UNOFFICIAL`), as `clamscan` does | none |
| Names for facts the two engines name differently | exav's (e.g. `Heuristics.ELF.StrippedSectionHeaders`) | ClamAV's (e.g. `Heuristics.Broken.Executable`) | none |
| `.imp` match of a PE32+ | matches (hashed as a PE32) | none (clamscan makes no import hash for a PE32+) | none |

A flag given explicitly wins over the preset. Everything else stays on exav's
defaults: `--max-matcher-bytes`, the three PE emulation budgets, the spill settings,
`--detect`/`--no-detect`, passwords, and the update, network and worker
settings.

For the complete `clamscan` / `clamd` / `clamdscan` surface against exav's, see
the [ClamAV flag matrix](/scanner/reference/clamav-flag-matrix/).

## Other

| Flag | Description |
|---|---|
| `-h`, `--help` | Print the help (`-h` a summary, `--help` the full text). |
| `-V`, `--version` | Print the version. |

## Exit codes

`0` `OK`, `1` `FOUND`, `2` `ERROR`, `3` `PARTIAL`, unless `--partial-as` says
otherwise. When files differ, `1` wins over `2`, and `2` over `3`; see
[Verdicts & exit codes](/scanner/reference/verdicts/#process-exit-code).
