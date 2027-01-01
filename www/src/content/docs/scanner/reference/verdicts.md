---
title: Verdicts & exit codes
description: The complete mapping from exav verdict to clamscan/clamd status tag to process exit code.
---

Every scanned file resolves to exactly one verdict. Each maps to a
`clamscan`/`clamd`-style status and contributes to the process exit code. This is
the contract behind [never a silent clean](/scanner/concepts/design-principles/#never-a-silent-clean).

## Exit code 3 means "look at this"

`3` means a file could not be fully examined: it was encrypted, hit a limit, or
used a codec with no decoder. It is not a scanner failure; that is `2` (an
unreadable path, a database that would not load), as in ClamAV. A file exav
could not fully read is a good hiding place, so route `3` to a person.

## The mapping

Every result line ends in its status, and each status is one exit code:

| Verdict | Line | Status | Exit |
|---|---|---|---|
| Clean | `path: OK` | `OK` | `0` |
| Infected | `path: <Signature> FOUND` | `FOUND` | `1` |
| *(exav itself failed)* | `path: <message> ERROR` | `ERROR` | `2` |
| Limits exceeded | `path: <reason> LIMITS-EXCEEDED PARTIAL` | `PARTIAL` | `3` |
| Unscannable | `path: <reason> UNSCANNABLE PARTIAL` | `PARTIAL` | `3` |
| Password protected | `path: <reason> PASSWORD-PROTECTED PARTIAL` | `PARTIAL` | `3` |

The grammar is `path: [reason ][CATEGORY ]STATUS`, with the status last, where
`clamscan` puts `OK` and `FOUND`. The three categories sub-classify a `PARTIAL`.
`ERROR` lines go to stderr, the rest to stdout; all of them are written to
`--log`, and `--quiet` drops only the `OK` lines and the summary.

## What each `PARTIAL` category means

- **`LIMITS-EXCEEDED`**: a limit stopped the scan before it completed. The
  reason names it; [Limits](/scanner/reference/limits/#which-one-do-i-change) says which
  flag raises it, where one does. The limits are `--max-input-bytes`,
  `--max-object-bytes` (an object too large for the checks that parse it whole,
  or a member too large to hold with spilling off), the extraction and matcher
  budgets, the ratio,
  recursion and member caps, `--max-pe-emulation-steps`,
  `--max-pe-stub-steps` and `--max-pe-idle-steps`, `--max-kdf-rounds` (passwords
  not all tried), `--max-page-links`, a stream past the spill
  budgets, a daemon job past `--max-scan-secs`, the YARA step and match budgets,
  a bytecode signature that ran out of steps, and the engine's internal step
  budgets.
- **`UNSCANNABLE`**: something was recognised but could not be decoded (an
  unsupported codec, a RAR member continuing in another volume, a read error).
  Raising a limit changes nothing. The container's own bytes are still scanned;
  only what it holds could not be reached. A file cut short (a download that
  stopped, the first part of a split ZIP) is not this when every byte it holds
  was decoded and scanned: the rest is absent, not unread
  ([How extraction works](/unpack/how-it-works/#recovering-what-a-naive-reader-would-skip)).
- **`PASSWORD-PROTECTED`**: an encrypted member exav could not decrypt. Scan
  again with `--passwords` (repeatable) or a `.pwdb` database to decrypt it. A
  member exav did decrypt, with one of those or a
  [built-in password](/scanner/reference/formats/#encryption-and-passwords), is scanned like
  any other and does not make the file `PARTIAL`. A ZIP member marked encrypted
  that no password opens is reported even when its stored bytes read as plain
  content, which is scanned too. Encrypted mail (S/MIME, PGP),
  Office files under rights management, and BitLocker and LUKS disks are
  `PASSWORD-PROTECTED` too, though no password opens them here: to let encrypted
  mail through, set `--partial-as password-protected=ok`.
  `--partial-as password-protected=found` is separate: it reports any
  encryption, decrypted or not (see
  [`--partial-as`](/scanner/reference/cli/#what-an-unscannable-object-becomes)).

## Process exit code

A run over several inputs exits with one code. When the files differ, the
highest-ranked status wins, in this order:

1. **`1`**: any file was `FOUND`. A detection stays true even if a limit was also
   hit or another file failed to open.
2. **`2`**: otherwise, any file produced an error. An error casts doubt on the
   whole run, where a partial is a fact about one object.
3. **`3`**: otherwise, any file came back `PARTIAL`.
4. **`0`**: otherwise; everything fully scanned and clean.

So one infected file among a thousand clean ones and one unreadable path exits
`1`; an unreadable path next to an encrypted archive exits `2`. The ranking
applies after [`--partial-as`](/scanner/reference/cli/#what-an-unscannable-object-becomes)
has turned each `PARTIAL` into the status it asks for.

`0`, `1` and `2` mean what they mean in `clamscan`. `clamscan` returns `OK` and
exit `0` for a file it could not fully scan; `--partial-as` maps `3` to any of
the other codes, and `--clamav-compat` installs `--partial-as ok`. See
[Migrating from ClamAV](/scanner/guides/migrating-from-clamav/).

`--ping` sits outside the ranking: it exits `0` if the daemon answered and `2`
if it did not. A one-shot run stopped by `--max-scan-secs` keeps the ranking:
`1` if it had found something, then `2` if a file had failed, and otherwise
the code `--partial-as` gives `LIMITS-EXCEEDED` (`3` by default). Under
`--clamav-compat` with no `--partial-as` of your own that code is `2`, since
files were left unscanned; a policy you give decides it as it does without the
preset.

A folder scan of several files at once (`--workers N`) does not end in the
middle of its output. The results that are done are printed, in the order of
the files, and each file of the folder that was not scanned is named, as
`path: not scanned, --max-scan-secs was reached LIMITS-EXCEEDED PARTIAL` (as an
`ERROR` where the exit code is `2`), in JSON and in `--log` too. That line is
never an `OK`, whatever `--partial-as` says: the option decides the exit code
only. No summary is printed, and the paths and split archives that came after
the folder are not scanned.

## On the clamd wire

`clamd`'s vocabulary is `OK`, `FOUND` and `ERROR`. `clamdscan` 1.4.3 rewrites a
status it does not recognise to `OK` and exits `0`, so `PARTIAL` on that wire
would turn a fail-closed answer into a fail-open one. A `PARTIAL` therefore
travels as `ERROR`, with the same `path: <reason> <CATEGORY> ERROR` grammar; the
category is what distinguishes it from a real failure, which has none:

```text
big.bin: file size 3145728 exceeds max-input-bytes 1048576; scanned first 1048576 bytes only LIMITS-EXCEEDED ERROR
gone.bin: cannot open file ERROR
```

An exav client (`--connect`) reads the category back and reproduces the local
exit code, so a daemon scan and a one-shot scan agree. `clamdscan`, a milter or
any other clamd client sees both as `ERROR`: `clamdscan` exits `2`, stricter
than `clamscan`'s `0` and the closest the protocol allows.

The lever is `--partial-as`, set on the daemon (a `--connect` client refuses
it). `ok` answers `OK`, `found` answers a `Heuristics.*` detection, and `error`
drops the category from the reply, so every client, exav's included, reads it
as an operational failure. On a local line and in JSON, `--partial-as error`
keeps the category and reports status `ERROR`, exit `2`.

A stream over `--max-input-bytes`, or one larger than the daemon can hold, is
scanned as far as it was held and answered as a file over the limit is, so
`--partial-as` decides it the same way. A stream that ends before its
terminator is a plain `ERROR` whatever the policy: the object never fully
arrived, and `--partial-as ok` would otherwise answer `OK` to any client that
hangs up after a harmless first chunk.

## On the ICAP wire

ICAP has no scan status of its own: a proxy acts on the response, and other
clients read its headers. A `PARTIAL` is therefore blocked by default, as a
detection is, and the headers say why. An encrypted archive gives:

```text
ICAP/1.0 200 OK
X-Infection-Found: Type=0; Resolution=2; Threat=Heuristics.Exav.PasswordProtected;
X-Exav-Status: PARTIAL
X-Exav-Category: PASSWORD-PROTECTED
X-Exav-Reason: <what could not be examined>
```

The body is a block page, which the proxy serves with an HTTP `403` in place of
the object.

- **`X-Exav-Status`, `X-Exav-Category` and `X-Exav-Reason`** are the status,
  category and reason of the result line. The reason is cut at 200 characters,
  and anything but printable ASCII in it becomes `_`.
- **`X-Infection-Found`** is there for clients that read only that header and
  take its absence for clean. The threat is named after the category
  (`Heuristics.Exav.LimitsExceeded`, `.Unscannable`, `.PasswordProtected`), so it
  cannot be taken for a signature.
  [`?infection-header=detections`](/scanner/guides/icap/#if-the-header-should-mean-a-database-hit-only)
  leaves it out.

A detection carries `X-Infection-Found` with the signature name and no
`X-Exav-*` header. A scan that failed is blocked too, with
`X-Exav-Status: ERROR`, a reason and no category, and
`Heuristics.Exav.ScanError` in `X-Infection-Found` under `?infection-header=blocks`.

`--partial-as` decides here as well:

| Value | The object | Headers |
|---|---|---|
| `partial` *(default)* | blocked | as above |
| `error` | blocked | as above, still `PARTIAL`: a proxy told of errors may stop using the scanner |
| `found` | blocked | `X-Infection-Found` alone, as for a detection |
| `ok` | delivered: `204`, or `200` with the message when the client sent no `Allow: 204` | the three `X-Exav-*`, never `X-Infection-Found` |

One case is blocked even under `ok`: an object larger than exav could hold, from
a client that sent no `Allow: 204`, since there is no full copy to send back.
[Delivering what exav could not examine](/scanner/guides/icap/#delivering-what-exav-could-not-examine)
has the details.

## Over HTTP

The [HTTP server](/scanner/guides/http/) answers `200` for `OK`, `406` for
`FOUND`, `422` for `PARTIAL` and `500` for `ERROR`, with the fields below in the
body. `--partial-as` changes the status, and the code with it. A request with
`?keepalive=` is always answered `202`: read `status` in the body.

## In JSON

`--json` and the daemon's `EXINSTREAM` use the same field names:

- **`status`**: `OK`, `FOUND`, `ERROR` or `PARTIAL`, the word the line ends with.
- **`category`**: `LIMITS-EXCEEDED`, `UNSCANNABLE` or `PASSWORD-PROTECTED`, on a
  `PARTIAL`, and on an `ERROR` that `--partial-as error` made from one. A real
  failure has none.
- **`reason`**: the explanation (`signature` instead, on a `FOUND`).
- **`location`**: on a `FOUND` inside an archive or a document, the path of the
  member it is in, such as `inner.zip/evil.exe`. A scan that hands its files to a
  daemon with `--connect` has none.
