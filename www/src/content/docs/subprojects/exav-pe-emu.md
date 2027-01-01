---
title: exav-pe-emu
description: A sandboxed x86-32 emulator that unpacks runtime-packed Windows executables by running their stub and capturing the image it rebuilds.
---

**An x86-32 emulator that unpacks packed executables by running them.** It runs
the packer's own stub and captures the original image when the stub jumps to it,
whatever the packer compresses or encrypts with.

```bash
cargo add exav-pe-emu
```

```rust
let file = std::fs::read("packed.exe")?;
let report = exav_pe_emu::unpack(&file, &exav_pe_emu::EmuLimits::default());
match report.unpacked {
    // `u.data` is the rebuilt image in memory layout, for scanning rather than
    // running; `u.reached_oep` says whether the stub jumped to it.
    Some(u) => std::fs::write("unpacked.bin", &u.data)?,
    // Nothing is invented: this says why the stub was not followed.
    None => eprintln!("{}", report.stop),
}
```

## The PE reader

The crate also holds the PE reader that exav's scanner, its unpacker and the
emulator share, as `exav_pe_emu::pe`: the headers, where an address in memory is
in the file (by the Windows loader's rule, clamscan's or yara-x's), and the
import, export and resource tables. It is always built, with no dependency and no
`unsafe`. The emulator is behind the `emu` feature, on by default: a crate that
wants the reader alone depends on exav-pe-emu with `default-features = false`,
and compiles no emulator, no `exav-x86` and no `rustc-hash`.

```rust
use exav_pe_emu::pe::{Pe, Reading, RvaMap};

let file = std::fs::read("program.exe")?;
if let Some(pe) = Pe::parse(&file) {
    let map = RvaMap::new(&pe, Reading::Loader);
    let entry = pe.optional.as_ref().and_then(|o| map.offset(o.entry_point));
    println!("{} sections, entry point at file offset {entry:?}", pe.sections.len());
}
```

## CLI

The crate also ships an `exav-pe-emu` command. It is in each
[release](/scanner/getting-started/installation/#prebuilt-binaries), as
`exav-pe-emu-<tag>-<target>`, or:

```bash
cargo install exav-pe-emu --locked

exav-pe-emu packed.exe                 # report, and write packed.exe.unpacked
exav-pe-emu -o out.exe packed.exe      # choose the output path (one input only)
exav-pe-emu -d out/ a.exe b.exe        # write each image into out/
exav-pe-emu --report-only packed.exe   # write nothing
exav-pe-emu --trace packed.exe         # also print the Windows calls and the last instructions
exav-pe-emu --max-pe-stub-steps 2000000000 big.exe  # instruction budget per file (default 1000000000)
exav-pe-emu --max-pe-idle-steps off packed.exe      # instructions without a new page written (default 64 million)
```

It prints what the stub did for each input, and also writes any other PE image
found in memory the stub allocated (`<input>.allocation-N`). Exit status: `0` if
every input gave back an image, `1` if any did not, `2` on a usage or I/O error.
Both budgets take a number or `off` (in any case; `0` too), as the scanner's
do, and `EXAV_MAX_PE_STUB_STEPS` and `EXAV_MAX_PE_IDLE_STEPS` set them as well;
a flag wins over its variable. With both `off`, a stub that never ends is never
stopped.

`cargo install exav-pe-emu --profile fast-build --locked` is a shorter build that needs
less memory, for a larger and slower binary (see
[Installation](/scanner/getting-started/installation/#from-cratesio)).

## Why run the stub

A packed executable is not the program that runs. A decoder per packer is a race
against authors who change their format every build, and only covers packers
someone has already reverse-engineered. But every packer has to rebuild the
original program in memory and transfer control to it, or it would not run. That
moment is packer-independent, and it is what this captures. Coverage measured on
real packers is on the [PE stub emulation](/scanner/concepts/pe-emulation/#measured-coverage)
page.

## What is emulated

Enough Windows that a stub cannot tell, and nothing more:

* **A sparse 32-bit address space:** pages appear when touched, so a hostile
  `SizeOfImage` is not a memory bomb; unmapped access faults; every page
  remembers whether it was written and whether it has executed.
* **The instructions stubs use:** integers, flags, shifts, string primitives, the
  x87 subset (including the `fnstenv` program-counter trick), MMX/SSE data
  movement and shuffles, BCD, `crc32`, and the trap flag, so a stub that
  single-steps itself through its own exception handler runs as on hardware.
* **The loader's work:** TEB/PEB, the three module lists, synthetic
  `kernel32`/`ntdll`/`user32` with walkable export directories, and import
  binding, because a stub calls `LoadLibraryA` through the slot the loader filled
  in.
* **Structured exception handling** with `CONTEXT` resume, on-demand stack
  growth, and a read-only view of the file being emulated, so a self-extracting
  stub can read its own overlay.

## What is not

* **No host access.** No syscalls, filesystem, network or processes; the only
  file that resolves is the one passed in, read-only. Malware here is
  interpreted, never executed.
* **No virtualizing protectors** (VMProtect, Themida, Enigma): they translate the
  functions they protect to a private bytecode at build time, so those never
  exist as native code in memory to capture.
* **No `unsafe`.** `#![forbid(unsafe_code)]`: every access is bounds-checked and
  every stop is a value, never a panic. Decoding is
  [`exav-x86`](/subprojects/exav-x86/), itself dependency-free and
  `#![forbid(unsafe_code)]`.

## Bounds

An instruction budget, a resident-page cap, a dump-size cap, and an idle window
(`max_idle_ticks`) that ends a stub spinning in an anti-emulation delay loop, all
set through `EmuLimits`. The defaults (1,000,000,000 instructions, 192 MiB of
pages, a 64 MiB dump, 64,000,000 instructions without a new page written) suit
one sample on its own; the two step budgets are the scanner's
(`--max-pe-stub-steps`, `--max-pe-idle-steps`). The scanner runs each stub with
a quarter of `--max-object-bytes` for pages and an eighth for the dump (64 and
32 MiB at the default), the rebuilt image may take half of it, and it names the
flag when one runs out. It also caps the total across every packed
executable in one file (`--max-pe-emulation-steps`).
