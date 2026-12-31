# hayro-syntax in exav-unpack

A copy of hayro-syntax 0.10.0 (upstream commit
`3edadef18b22fa36c9e836306beac99282fa1ff7`, SHA-256 of the `.crate`
`c55fe29b7de834c2dd0f248c06ac6f2d67e6943ddfecfc409bdba7d58fdc4f9e`), exav's own code since the copy. It is the
one PDF parser of exav: the scanner's members (streams, scripts, links,
embedded files, XFA, the image screen) and the visible text and drawn path
(through the `font` and `interpret` copies in exav-render) read through it. It
is built with the `pdf` feature; `pdf-pages` adds the operators of a page's
content and the decoding of its pictures. The licences of upstream (`LICENSE-APACHE`, `LICENSE-MIT`)
and its `CHANGELOG.md` are kept here.

Upstream is followed by hand. Its behaviour fixes up to commit
`828b08a1bbae22040b3394d69a3abdce1e4cf4c5` are taken into this copy, in its
own code, except those noted under "Not taken". The fuzz target `pdf_readers` reads each
input with this copy and with upstream 0.10.0 from crates.io, so that only the
differences below show.

## What differs from upstream, by behaviour

Packaging

- `std` only: no `no_std` types, no `std` or `unsafe` features. No `unsafe`
  code (upstream's cached pages used a transmute: the pages hold the reader by
  reference instead).
- Upstream's own MD5, SHA-2, AES and RC4 are removed: the hashes and AES-CBC
  are the RustCrypto crates (`md-5`, `sha2`, `aes`, `cbc`), RC4 is
  `crate::formats::offcrypto::rc4` (`crypto/primitives.rs`). Without the
  `decrypt` feature none of it is built and no file is opened with a key.
- The paths of the crate are `crate::hayro::syntax::`.
- `PdfData<'d>` borrows the bytes of the file (or shares an owned buffer), and
  `XRef` and `Pdf` carry that lifetime, so a file is read without a copy.
- `SmallVec` is `crate::hayro::smallvec`, exav's own, with no `unsafe`, in the
  three copies.

Reading what is damaged (the base is hayro's reading, widened to what pdf.js
reads)

- The objects can be read by their headers, in file order (`walk.rs`,
  `XRef::read_at`, `XRef::for_walk`), whatever the cross-reference data says,
  which is how the scanner finds every object. An object that does not parse
  still gives the entries of its dictionary before the damage
  (`Dict::read_partial`, `XRef::salvage_at`).
- A hex string runs to the next `>`, skips what is not a hex digit, and an odd
  last digit is the high nibble; `<<` is never a string.
- A literal string left open runs to the end of the data. The line ends in a
  literal string can be read as written (the scanner reads a file a second time
  that way when a string had a CR or CR LF in it, so that a script is matched
  both as the specification and as pdf.js read it).
- A number: `--5` is -5, a second `.` ends the number (`1.5.3` is 1.5 and .3),
  an exponent is read (`1e5`, `2.5E-3`). A token that starts like a number and
  is not one (`0x10`, `-x`) is skipped as a keyword.
- A key with no value before `>>` (`<</A >>`) has no value; the entries after
  it are read.
- A value nested more than 512 levels is passed over, not read, and the rest of
  the object is read; the reader notes the cut (the scanner reports it).
- White space between `stream` data and `endstream` has no bound.
- A stream is read however its end is damaged: at its `/Length` bytes when the
  end of the stream follows them, whole or misspelt; else to the next
  `endstream`; with none, to the next object header (the scanner then says that
  a filtered stream may be short). The `stream` keyword needs no end of line;
  with other bytes after it on its line, the data may start on the next one, as
  pdf.js reads it. The positions of `endstream` are found once per file.
- A walk over the objects goes on at the first header inside a stream that does
  not end where its `/Length` says (`walk::resume_after`).
- An object is read past white space and comments before its header, as pdf.js
  reads it, so an offset on the line end before a header is no damage. An offset
  on another object is damage, whatever that object's type.
- The scan that rebuilds a damaged cross-reference table goes on past the data
  of a stream where the walk does, and reads no dictionary across a header that
  starts a line or follows `endobj` or `endstream`.
- That scan reads a share of the file (`xref.rs`, `REBUILD_PER_BYTE`), so that
  its time is linear. What it reads of the trailers' roots is in the same share,
  and each root is read once. A rebuild that leaves something unread is noted
  (`Counters::take_rebuild_cut`, `LoadPdfError::Unread`).
- A key written twice is read by its first entry, as upstream does, except
  for the encryption entries of a trailer, where the last is read as pdf.js
  does (`Dict::get_raw_last`).
- In content, an operand that does not read is passed over, up to 64 of them,
  an operator takes the last of too many operands, and one whose operands are
  missing is a `Fallback` (upstream ends the content at each). Content that is
  given up says so (`is_cut`).
- A page does not keep its decoded content (`Page::content`), and pages share
  the resources they inherit.
- An object stream's members are read once, in any order (upstream leaves out
  one whose offset is not past the one before; pdf.js refuses the stream, and
  MuPDF reads it). Of several with one offset, the first is read.
- The object streams of a file are held to four times what one stream may
  decode to, in all, and the cross-reference streams to once; a table naming
  more objects than fit in as much memory is rebuilt.
- A node of the page tree is one with `/Kids` that is not typed `/Page`, and
  any other is a page, as in pdf.js (upstream goes by `/Type /Pages`).
- A reference whose generation reads as 0 (`7 .5 R`) is read, and so is one
  with no space before the `R` (`8 0R`), and one whose generation is no number
  for a letter in it (`7 -x R`, read as 0; pdf.js refuses the object). One
  with comments in it (`8 % \n 0 R`) is read, as other readers do.
- `/Predictor 0` is no predictor, as other readers read it (upstream refuses
  the stream).
- The `stream` keyword may have one damaged byte (`stre\0m`); pdf.js reads no
  stream there.

Limits (settings of the scanner, not constants)

- Every byte parsed and every byte decoded is counted, and the room the caller
  sets (`Counters`: parsed bytes, room, entries, decoded bound) is never
  passed. A reader that fails after scanning far ahead is charged for it
  (`Reader::reach_in`; the reach and the depth cut are fields of the reader,
  so no state is shared between objects or documents).
- The decoders (Flate, LZW, ASCII85, ASCIIHex, RunLength, the predictors) stop
  at the bound (`--max-object-bytes`) and say how they ended (`Step`: cut,
  damaged, failed, predictor unreadable). Flate inflates with `miniz_oxide`
  0.9, the version `flate2` resolves to. What a decoder gives before a failure
  is kept. The image filters are under "Pictures" below.
- The bound on what a stream decodes to is given when the file is opened, and
  holds for the cross-reference streams too.
- What is decoded and interpreted, repeats included, is counted
  (`Counters::add_work`) against `set_max_work`.
- Before the scan of a walked file the bytes read to follow references are
  held to a share of `--max-extracted-bytes` (`Counters::set_max_followed`).
- Objects read one to read the other are followed 64 deep (`xref.rs`,
  `MAX_READS`).
- Streams are decoded `decode_bounded`, which reports why it stopped; the
  object streams of a crafted file are not decoded past the room.

Encryption (the `decrypt` feature gates the ciphers and SASLprep)

- A file is opened by `Pdf::with_decryptor` with a key found by the scanner
  (`crypto/readings.rs`): the encryption dictionary is found by walking the
  objects (the last of that number with its keys wins), several dictionaries
  and the `/ID`s are tried, and the file is read plain too when the first walk
  does not see the dictionary. A dictionary that cannot be read, or that no
  password opens, is refused, not taken for none, unless only the walk that
  takes headers in the text of streams finds it.
- A handler name that is not `Standard` (damaged) still has the standard
  handler tried; only a password that authenticates opens the file. Stray
  delimiters between `trailer` and its dictionary are passed over.
- Version 3 is read as version 2; a version 4 dictionary with no `/Length` has
  the length of the crypt filter `/StmF` names, in bits or, under 40, in
  bytes; a crypt filter name the document does not define reads as the
  document's streams; a filter with an unknown method leaves data as it is, and
  a stream that names one is reported as one with an unknown filter.
- A revision 5 or 6 password that does not open the file is tried again
  prepared with SASLprep.
- Data too short to hold an IV or a key of the wrong size is left as it is,
  and still scanned.
- Metadata the document says is not encrypted is not decrypted.

Used by the scanner only (new API)

- `Pdf::with_decryptor`, `XRef::read_at`, `XRef::for_walk`, `XRef::counters`,
  `Header` and `find_header` (`walk.rs`), `startxref.rs` (the cross-reference
  position found from the end of the file, as pdf.js finds it).

Pages and resources

- A page box with no area is as if absent, and a page with no usable media box
  is US Letter (upstream: A4), as pdf.js does.
- A form named in a resource dictionary is read apart from the objects that led
  to it, so it may name a resource dictionary one of them used. Upstream passes
  an `Origin` in place of the reader context, which this copy keeps. A font
  is read the same way, for the Type 3 fonts that do this.
- A rebuilt file that is encrypted and not opened says so.

Used by the viewer's engine (new API)

- `Page::user_unit`.

Pictures

- The last filter of a stream can be decoded a row at a time, with the
  predictor undone row by row (`filter/rows.rs`, `ccitt::packed_rows`), through
  the same decoders as a whole decode. The frame size of a JPEG, JPEG 2000 or
  JBIG2 image can be read before it is decoded.
- The JBIG2 and CCITT decoders are called by `crate::jbig2` and `crate::ccitt`,
  which exav-render's image readers use too. A JBIG2 stream is read strictly
  first, then for what it still gives and is said to be damaged.
- A JPEG drawn small is decoded at a half, a quarter or an eighth of its size
  (`dct::reduced`). The decoder is `crate::jpeg`, not the zune-jpeg crate.

`BrotliDecode`

- Decoded by the `br` reader of `content_coding`, within the bound of the other
  filters (upstream has its own decoder, unbounded).

Not taken

- The removal of the fallback to the `/F` and `/DP` keys of a stream dictionary
  for its filters: abbreviated keys of inline images are expanded where the
  image is read, and the scanner still reads the short forms elsewhere.
