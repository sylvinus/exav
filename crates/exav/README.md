# exav

**A fast, memory-safe malware scanner.** A scanning CLI and a `clamd`- and
ICAP-compatible daemon that also takes files over
[HTTP](https://exav.org/scanner/guides/http/), loading ClamAV's own signature
databases, with no file-size limit.

This crate is the `exav` binary. It reads `.cvd`/`.cld`, `.ndb`/`.ldb`/`.hdb`/…
and YARA `.yar`/`.yara`, and answers the `clamd` wire protocol, so `clamdscan`,
milters and existing client libraries talk to it unchanged. It prints
`clamscan`'s output format; its flags are its own, and one `clamscan` has that
exav lacks stops the run rather than being ignored.

```sh
cargo install exav --locked

exav file.bin                      # scan one file
exav /var/www                      # scan a directory, recursively
cat file.zip | exav -              # scan stdin
exav -d /var/lib/clamav /data      # use an existing ClamAV signature directory
exav --listen 0.0.0.0:3310 -d /var/lib/exav       # serve the clamd protocol
```

Two things it does that ClamAV does not. **A file too large to scan is never
reported clean**: anything that stops a full scan comes back as status
`PARTIAL` under `LIMITS-EXCEEDED`, `UNSCANNABLE` or `PASSWORD-PROTECTED`, and
exits 3, where `clamscan` reports `OK` and exits 0. Exit `2` keeps ClamAV's
meaning, the scanner itself failing, so `3` is an addition rather than a
reused code. And **one daemon serves clamd, ICAP and HTTP**:
naming a `clamd://` and an `icap://` address on `--listen` replaces a
`c-icap` + `clamav` container pair over one loaded database and one pool of
scan workers, and an `http://` address adds the HTTP server to them.

exav ships **no signatures** (the ClamAV database is GPL). Fetch them with
`freshclam` or `cvd`, or let `--auto-update` keep a directory current.

`cargo install` builds with fat LTO and one codegen unit, which needs about
3 GiB of memory; `--profile fast-build` is a shorter build that needs less, for
a larger and slower binary.

Full documentation, including the ClamAV flag matrix and the migration guide, is
at **[exav.org](https://exav.org)**.

> **Status: young project.** The CLI, the `clamd` wire protocol and the exit
> codes are the stable surface; the Rust API is `0.0.x` and may break in any
> release. Validate coverage on your own corpus before you rely on it.

Licensed under MIT. The library crates it is built from are
[`exav-core`](https://crates.io/crates/exav-core),
[`exav-unpack`](https://crates.io/crates/exav-unpack),
[`exav-pe-emu`](https://crates.io/crates/exav-pe-emu),
[`exav-imagehash`](https://crates.io/crates/exav-imagehash),
[`exav-render`](https://crates.io/crates/exav-render),
[`exav-qr`](https://crates.io/crates/exav-qr),
[`exav-x86`](https://crates.io/crates/exav-x86) and
[`exav-update`](https://crates.io/crates/exav-update).
