# exav-grep

**`grep`, but it can see inside archives.**

Ordinary `grep -r` stops at the container: a ZIP, ISO, 7z or Word document is one
opaque binary blob to it. `exav-grep` walks *into* containers, recursively, and
searches every member as if it were a file on disk, reporting matches with a
path that shows the nesting.

```sh
exav-grep -r 'BEGIN RSA PRIVATE KEY' backups/
backups/2024.zip!home/dev/keys.tar!id_rsa:1:-----BEGIN RSA PRIVATE KEY-----
```

```rust
use std::io::Write;
use exav_grep::{Matcher, Options, Searcher};

let matcher = Matcher::fixed("password", false)?;
let mut searcher = Searcher::new(matcher, Options::default());
let mut out = std::io::stdout().lock();
// The sink returns `true` to keep going, `false` to stop the search. A path
// and a line are bytes: `write_to` writes them as they are.
searcher.search_path(std::path::Path::new("backup.zip"), &mut |ev| {
    ev.write_to(&mut out).and_then(|()| out.write_all(b"\n")).is_ok()
})?;
```

## Bounded memory, no path from the archive

No member is ever written under its own name, so the zip-slip / path-traversal /
symlink class of bug does not arise: there is no path to traverse to. A container
inside a member too large to hold may go to an unnamed spill file
(`--spill-dir off` writes nothing). Extraction runs
under the same decompression-bomb budgets the exav scanner uses, so a malicious
archive cannot turn a search into an unbounded allocation.

A file is never read whole past `--max-object-bytes`: a container is walked through a block
cache, and anything else is searched a megabyte at a time. A 3.4 GB log was
searched with an 18 MB peak, and a 1.5 GB stored member of a ZIP with 280 MB.
A member up to `--max-object-bytes` (256 MiB) is held, so that a container
inside it can be opened; a longer one is searched as it is read, and a
container in it is opened through a spill file or, with none, over the member
decoded again where a read needs it (counted toward `--max-matcher-bytes`).
A line longer than that limit is reported unreadable.

`#![forbid(unsafe_code)]`, in this crate and in the extractor beneath it.

## Members that cannot be read are reported

A member that cannot be decoded (an unsupported codec, encryption without a
working password, a budget stop) is **not silently omitted from the results**.
It is surfaced as its own event, because "no matches" and "I could not look" are
different answers, and quietly conflating them is how a search tool lies to you.

The CLI prints those to stderr and sets a distinct exit code:

| code | meaning |
|---|---|
| 0 | matches found |
| 1 | no matches |
| 2 | a usage or I/O error |
| 3 | **no matches, but some members could not be read**: the search was incomplete |

Exit code 3 is the one that matters. Anything that scripts a search for secrets
or indicators across an archive tree needs to know the difference between a
clean result and an incomplete one.

## Formats

Whatever [`exav-unpack`](https://crates.io/crates/exav-unpack) opens: ZIP, RAR,
7z, tar and every common compressor, ISO and disk images, OLE/CFB and OOXML
documents, PDF, email (MIME/TNEF), CAB, ARJ, LHA, ZOO, EGG, ALZ and more,
nested arbitrarily deep, each format behind its own Cargo feature.

## License

MIT. Full documentation: [exav.org](https://exav.org/subprojects/exav-grep/).
