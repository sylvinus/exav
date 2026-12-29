# exav quirks & notable behaviors

The stories behind some of exav's less-obvious behaviors, collected partly for
the record, partly because they make good talk material. Everything here is
either exav's own design decision or a **public** fact (a published Microsoft/RFC
spec, a documented ClamAV default). Nothing in this file is derived from reading
ClamAV's (GPL) source; where exav matches a ClamAV behavior it does so from the
public spec, and that is noted.

---

## `VelvetSweatshop`: the password that isn't a secret

If you build a malware corpus and scan the spreadsheets, a striking number report
as **encrypted / password-protected**, yet they open in Excel with no password
prompt at all. The trick is a single hard-coded string: **`VelvetSweatshop`**.

`VelvetSweatshop` is the *default* password Microsoft Excel uses when a workbook
is encrypted with the default settings. Excel tries it automatically on open, so
a document "encrypted" with it opens **silently**: no prompt, no friction. That
combination is exactly what a malware author wants:

- To a scanner that stops at "encrypted", the payload is **opaque**: it can't
  see the macros or the embedded objects, so it reports clean (or, in exav's
  case, `PASSWORD-PROTECTED`).
- To the victim, the file opens **normally** and the macros run.

So `VelvetSweatshop` is a real-world evasion primitive: encrypt-to-hide while
staying zero-click to the target. It applies both to legacy `.xls` (BIFF, RC4 /
RC4-CryptoAPI encryption) and to OOXML `.xlsx`/`.docx` (AES). The mechanism is
fully public: Microsoft's **[MS-OFFCRYPTO]** documents the key derivation and
ciphers, and **[MS-XLS] §2.4.117** documents the legacy `FilePass` record that
marks a workbook stream encrypted.

**How the decryption works** (from [MS-OFFCRYPTO], so exav can implement it
clean-room):

- *Legacy XLS (BIFF8)*: the `Workbook`/`Book` stream begins `BOF` then a
  `FilePass` record; encryption type 1 is RC4 (basic) or RC4-CryptoAPI. The key
  is derived from the UTF-16LE password + a salt (MD5 for basic RC4; SHA-1 for
  CryptoAPI), a verifier block confirms the password, then the stream is RC4
  block-decrypted in 1024-byte blocks (re-keyed per block) with a handful of
  records left in plaintext.
- *OOXML standard encryption*: an OLE2/CFB wrapper holds `EncryptionInfo` +
  `EncryptedPackage`; the key is `SHA-1(salt ‖ UTF-16LE(password))` spun **50000**
  times, an AES-128-**ECB** verifier confirms it, and the package is AES-128-ECB
  decrypted back into the real `.xlsx` ZIP.
- *OOXML agile encryption* (modern default): AES-256-CBC with a per-blob KDF;
  more involved, same idea.

**exav's implementation:** exav auto-decrypts the legacy XLS **RC4-basic**
and **RC4-CryptoAPI** schemes (`crates/exav-unpack/src/formats/ole_crypto.rs`),
trying `VelvetSweatshop` and the empty password by default (plus any
`--passwords`), then scanning the recovered `Workbook` content, so the hidden
macros/strings become visible. It was implemented clean-room from [MS-OFFCRYPTO]
§2.3.6 / §2.3.5 and [MS-XLS] §2.4.117, verified **byte-exact against an
independent oracle** on real samples (RC4-basic) and cross-checked against the
reference verifier (CryptoAPI). On a live malware corpus, ~240 XLS that were
opaque `PASSWORD-PROTECTED` now decrypt: 180 surfacing
`Heuristics.OLE2.ContainsMacros`, the rest scanned clean; only the handful using
a *non-default* password stay `PASSWORD-PROTECTED` (correctly: we don't know
it). The same module also covers the legacy **XOR obfuscation** scheme
([MS-OFFCRYPTO] §2.3.7) and both OOXML schemes, **standard** (AES-ECB, SHA-1
spun 50000×) and **agile** (AES-CBC, per-blob KDF), with `ole.rs` routing an
`EncryptionInfo` + `EncryptedPackage` compound file through the decryptor and
scanning the recovered `.zip`. A document that still won't open is reported
`PASSWORD-PROTECTED`, never a silent clean.

> Talk aside: the string `VelvetSweatshop` has been the Excel default since the
> late 1990s. It is, as far as anyone can tell, an inside joke that shipped, and
> two decades later it is still active malware infrastructure.

---

## "Never a silent OK": what exav does when it *can't* fully scan

exav's headline safety property is that it **never returns a clean verdict for a
file it could not fully scan**. If a member is encrypted, truncated, corrupt,
oversized, or hits a limit, exav says so (status `PARTIAL` under one of
`PASSWORD-PROTECTED`, `UNSCANNABLE` or `LIMITS-EXCEEDED`, exit code 3) rather
than `OK`.

This is a deliberate divergence from ClamAV. ClamAV's default triage collapses
*every* limit/parse/decrypt failure to **clean/OK**; the only knob that surfaces
them (ClamAV's `--alert-exceeds-max`) is off by default, and there is no knob at all for
the "unsupported codec / unpack failed" case. So out of the box ClamAV silently
reports OK for a broad class of not-fully-scanned files. exav treats that class
as *not a pass*.

A 10-minute differential run over a live-malware corpus (daily.cvd only) put real
numbers on the categories exav flags where ClamAV stayed silent:

| exav verdict | Real cause seen in the corpus | Legit vs actionable |
|---|---|---|
| `PASSWORD-PROTECTED` | Encrypted OLE2/OOXML Office docs (the `VelvetSweatshop` set); truly encrypted ZIP members inside APKs | Legit flag; decryption is the coverage gap |
| `UNSCANNABLE` | Truncated gzip (recoverable content, now salvaged, see below); >256 MB decompressed members (pattern-scanned, structural analysis skipped) | Mixed: one was a real gap, now fixed |
| `LIMITS-EXCEEDED` | Corrupt PDF deflate streams; malformed OLE2 directory ordering; truncated ZIP extra fields; compression ratio > 1000 (bomb guard); CAB folder over the buffer cap | Some legit guards, some over-strict (see gaps) |

In that run the "clam found but exav flagged not-fully-scanned"
bucket was **empty**: exav's carefulness never turned a real ClamAV detection
into a miss. It only ever flagged files ClamAV also called clean.

### The ClamAV-compat default limits (public facts)

For drop-in behavior `--clamav-compat` matches ClamAV's documented default limits, while
*reporting* rather than *silently passing* when one is hit:

| Limit | Default | On exceed |
|---|---|---|
| max file size | 100 MB | ClamAV: whole file clean · exav: `LIMITS-EXCEEDED` |
| max scan size (cumulative) | 400 MB | ClamAV: skip rest, clean · exav: flag |
| max recursion | 17 | ClamAV: skip deeper, clean · exav: flag |
| max files per archive | 10000 | ClamAV: skip rest, clean · exav: flag |
| max scan time | 120 s | ClamAV: abort, clean · exav: flag |
| files ≤ 5 bytes | ignored | both skip |

---

## Truncated-stream salvage: keep what you decompressed

A gzip whose stream is cut short (an "unexpected end of file" mid-DEFLATE) is
common in the wild: half-downloaded droppers, deliberately mangled tails. `zcat`
happily recovers everything before the cut; a lot of real malware lives in that
recoverable part (one corpus sample was a `gzip(tar(...))` of a Linux cron/shell
dropper).

Treating the decode error as fatal for that member (discarding the bytes decoded
so far and reporting `UNSCANNABLE`) would be a genuine miss: the payload is right
there in the recovered prefix.

exav **salvages** the prefix instead: on a decode error in the streaming member path,
the bytes decoded before the error (which `Read::read_to_end` already collected)
are scanned. The salvage nests: a truncated `gzip(tar(...))` decompresses the
gzip, walks the tar entries that are intact, and scans each. If a signature
matches, it's `FOUND`.

And if nothing matches, the verdict is **`OK`**, not "not fully scanned." This
is a deliberate refinement of the invariant: **exav scans for malware; it is not
a file-integrity validator.** When a *sequential* stream simply runs out of input
(truncation), exav has scanned every byte that *exists*: the missing tail is
*absent*, not *hidden*, so a clean result is a real clean. The
not-fully-scanned flag is reserved for content that is **present but unscanned**:
an encrypted member exav can't decrypt, a member in an unsupported codec, or a
member skipped to stay under a resource limit. Those are the cases where "there's
stuff here I didn't look at" is true and worth telling the user; a merely damaged
file is not. (A build with the `checksums` feature plus
`Budget::set_verify_checksums(true)` opts back into strict integrity; there is no
CLI flag for it.) A member cut by the end of its container gets the same answer
whether it is held in memory or, over `--max-object-bytes`, read where it lies.
exav-unpack, an extractor, reports such a member as an error (`-t`, `-x`, `-p`),
as tar and unzip do.

A RAR member cut by the end of its archive follows the same rule, whatever its
codec: the decoder gives every byte whose code lies wholly in the bytes present,
and none from the code the end cuts. A filter block cut by the end is filtered
as if whole and gives the leading bytes no missing byte reaches (the x86 filters
hold back their last 16). Under a password the headers confirm (RAR4
`-hp`, a RAR5 check value) it is read the same; a RAR4 member under `-p` alone,
cut before its CRC, has nothing that confirms its password and is reported as
encrypted. A RAR block header that fails its CRC (CRC-32 in RAR5, CRC-16 in
RAR4) is read as it stands and reported once the members are visited.

> Nuance for indexed formats: a truncated *zip* is subtler than a truncated
> gzip/tar: a cut central directory can leave *present* member data that a
> naive reader never enumerates, so "clean" would be a claim about bytes nobody
> read. exav closes that by scanning orphan local-file-header members
> (`scan_orphan_locals`), and by reporting rather than dropping any orphan it
> can't decode: encrypted, unsupported codec or deferred size each yield a
> metadata-only `Entry::unsupported` → `UNSCANNABLE`. The rule for the rest:
> `PARTIAL` only when bytes present in the input were not read. An orphan cut
> off by the end of the file (its extent runs past it, or its stream runs out
> of input there) follows the gzip rule above, whatever its codec: the bytes
> present are decoded and scanned, the rest is absent, and the cut does not
> make a zip cut short `PARTIAL`, the first part of a split zip among them.
> (A block codec, bzip2 or Zstandard, has nothing to give from the block the
> cut falls in, and LZMA none from its last few bytes: no decoder can get
> their content without the rest.) An orphan whose stream stops with more of
> the file after it is reported as not whole: nothing confirms its extent (no
> central directory; the size is the local header's, a data descriptor found
> by search, or a guess up to the next header), so its rest may be in those
> bytes. So is one damaged part way, or whose decoded size is not the one its
> header declares (a deflate stream damaged part way can decode on to its end
> without an error), and a member hidden between listed ones whose extent runs
> into the next.

The other containers follow the same rule: a 7z, SWF, NSIS, UPX, EGG, ALZ, HWP
3.0 or XAR member, or a VMDK grain or qcow2 cluster, damaged part way has what
decoded before the damage scanned and is reported; one cut off by the end of the
file is decoded as far as it goes and is not. A decoder that fails loses only
what it decoded and had not handed over: for LZMA (`formats::lzma::SansIo`) at
most what 1 KiB of input decodes to; for xz (`xz4rust`, which reports nothing
of a call that fails) the output of the failing call, which `formats::xz` caps
at 1 KiB; for bzip2, Zstandard, MSZIP and LZX the block or frame the damage
falls in.

A compressed RAR member is its whole stream, whatever size its header
declares: past a smaller size (unrar writes some such members whole, others
to their declared size), and as far as it goes before a larger one, neither
reported. A RAR5 window sized to
what the headers declare grows towards the member's dictionary as such a
stream goes on. The declared size is weighed only against the limits: over
what the object limit or the scan's total has left, the member is
LIMITS-EXCEEDED before it is decoded.

A DMG run (zlib, bzip2, xz, LZFSE) damaged part way keeps what decoded before
the damage, and the files there are scanned. The image is then reported
whatever those files hold, unless something is found: a decoder can run on past
damage before it notices it (zlib does), so bytes before the error may not be
the disk's. A run that decodes to more than its declared size counts as damaged
too.

A checksum that fails after a full decode is not damage: the bytes are scanned
and nothing is reported unless checksums are verified, in ZIP, gzip, EGG, RAR,
7z, WIM, ARC, ZOO, bzip2, lzip and UPX's `PackHeader` alike. A bzip2 block failing
its CRC and an lzip member failing its trailer do not stop the stream: the
blocks and members after them are decoded, and the mismatch is raised at the
end (`crate::checksum_mismatch`), as gzip's is. Three exceptions remain. The
CRC of an encrypted member (ZipCrypto, RAR, 7z AES) is how a candidate password
is confirmed; a 7z AES folder in which no member has a CRC cannot confirm one,
so it is read with the first password that decodes it and its members are
reported (PASSWORD-PROTECTED, unless something is found in them). A solid RAR member decoded after a member of its group that was
not decoded (failed, encrypted and unopened, stored, split or in an unsupported
method) gets a window without that member's bytes, so if its CRC disagrees its
bytes are not its own and it is reported. And xz (`xz4rust`) reports a block's
failed check as an error that loses the decoder's position, so it still counts
as damage there.

A UDIF image whose data fork opens with its first bzip2 or xz run, as hdiutil
writes UDBZ and ULMO images, starts with that run's magic. `detect` checks such
a file's last 512 bytes for a `koly` trailer (signature, version 4, size 512)
before calling it bzip2 or xz, one read made only for those two magics, and
exav-core's file typing defers to that answer.

(Interesting footnote from studying the ecosystem: ClamAV salvages a *truncated*
deflate stream but **discards** the recovered prefix on a hard mid-stream data
error, so on that specific case exav is now the more thorough of the two.)

---

## The unpacked image has to be reproducible

`exav-pe-emu` runs a packer's stub and captures the image it rebuilds. That
image is a scan target like any other: it gets hashed, matched against
signatures, and compared between runs. So the same input must produce the same
bytes, every time, and for a while it did not.

`GetProcAddress` resolved an export by scanning the trap table for a matching
`(module, name)`. The trap table is a hash map, whose iteration order depends on
a seed chosen per process, and more than one entry can match (a module created
twice under two spellings of its name, or an alias resolved after the export
table was built). The winner therefore varied from run to run. Because the
address is written into the **import table the stub rebuilds**, it landed inside
the recovered image: 45 of 276 corpus samples produced a different dump on
different runs of the same binary, differing by a handful of bytes in the IAT.

Nothing about that is visible in a verdict. The scan still completed, the stub
still unpacked, the tests still passed. What it broke is the ability to *check*
anything: a differential run against the previous build reports dozens of false
regressions, and a hash-based signature over the unpacked image matches only
sometimes.

The resolver now takes the lowest matching address, which is stable and also
prefers the module's own export table over a trap allocated later for an unknown
name. `an_export_resolves_to_the_same_address_whatever_the_map_order` pins it by
constructing the ambiguity in both insertion orders.

The general rule this is an instance of: **anything that reaches a scan result
must not be ordered by a hash map.** A `HashMap` lookup is fine; iterating one
to pick a winner is not.

---

## How these were found

All of the above came out of **differential testing**: running exav and a
reference `clamd` over the same live-malware corpus with the same signature set
and diffing every verdict (`scripts/difftest.sh`, see
[DIFF_TESTING.md](DIFF_TESTING.md)). Disagreements and exav's "not fully scanned"
bucket are where the interesting behavior hides; reviewing them is how the gzip
salvage gap and the `VelvetSweatshop` coverage gap surfaced.
