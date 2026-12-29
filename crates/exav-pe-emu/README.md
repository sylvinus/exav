# exav-pe-emu

A sandboxed, bounded **x86-32 emulator for PE runtime-packer stubs**. It runs
the stub of a packed Windows executable and captures the image the stub rebuilds
in memory: the general answer to unpacking, as opposed to a decoder written per
packer, per version.

Part of [exav](https://github.com/sylvinus/exav), used by `exav-unpack`, and
usable on its own.

The crate also holds the **PE reader** the scanner, the unpacker and the
emulator share, as `exav_pe_emu::pe`: the headers, where an address in memory
is in the file (by the loader's rule, clamscan's or yara-x's), and the import,
export and resource tables. It is always built, has no dependency and no
`unsafe`. The emulator is behind the `emu` feature, on by default; a crate that
wants the reader alone depends on this one with `default-features = false`, and
compiles no emulator, no `exav-x86` and no `rustc-hash`.

```rust
use exav_pe_emu::pe::{Pe, Reading, RvaMap};

let file = std::fs::read("program.exe")?;
if let Some(pe) = Pe::parse(&file) {
    let map = RvaMap::new(&pe, Reading::Loader);
    let entry = pe.optional.as_ref().and_then(|o| map.offset(o.entry_point));
    println!("{} sections, entry point at file offset {entry:?}", pe.sections.len());
}
```

```rust
let file = std::fs::read("packed.exe")?;
let report = exav_pe_emu::unpack(&file, &exav_pe_emu::EmuLimits::default());
if let Some(u) = report.unpacked {
    // `u.data` is the reconstructed PE, in memory layout.
    // `u.reached_oep` says whether the stub actually transferred control to it.
    std::fs::write("unpacked.exe", &u.data)?;
} else {
    // Nothing is ever invented: this says why the stub was not followed.
    eprintln!("{}", report.stop);
}
```

## Command line

`cargo install exav-pe-emu --locked` gives `exav-pe-emu`, which runs the stub of each
file it is given, says what happened and writes the image the stub rebuilt:

```text
exav-pe-emu packed.exe
exav-pe-emu --max-pe-stub-steps 2000000000 --max-pe-idle-steps off big.exe
```

Two flags set the bounds, with the names and defaults of the scanner's:
`--max-pe-stub-steps` (1,000,000,000 instructions per file) and
`--max-pe-idle-steps` (64,000,000 instructions without writing a page the stub
has not written before). Each takes a number or `off`, in any case; `0` is `off`
too. The scanner's variables, `EXAV_MAX_PE_STUB_STEPS` and
`EXAV_MAX_PE_IDLE_STEPS`, set them as well, and a flag wins over its variable.
With both `off`, a stub that never ends is never stopped.

The library's `EmuLimits::default()` has the same two defaults
(`DEFAULT_MAX_STUB_STEPS` and `DEFAULT_MAX_IDLE_STEPS`).

## What it does

Whatever a packer compresses or encrypts with, its stub must reconstruct the
original program in memory and jump to it. This emulator follows that:

* **Sparse 32-bit address space**: pages exist once touched, so a hostile
  `SizeOfImage` is not a memory bomb. Unmapped access faults; every page
  remembers whether it was written and whether it has executed.
* **An x86-32 interpreter**: integer, flags, shifts, string primitives (`rep`
  charged per iteration), the x87 subset stubs use (including the `fnstenv`
  program-counter trick), MMX/SSE data movement and shuffles, BCD, `crc32`, and
  the trap flag, so a stub that single-steps itself through its own handler runs
  as it would on hardware. Decoding is [`exav-x86`](../exav-x86),
  **decode-only**: no assembler, no code generation, nothing is ever executed
  natively.
* **Enough Windows to be believed**: TEB/PEB, the loader's three module lists,
  synthetic `kernel32`/`ntdll`/`user32` with walkable export directories,
  loader-side import binding, ~200 implemented exports, structured exception
  handling with `CONTEXT` resume, on-demand stack growth, and a read-only view
  of *the file being emulated* so a self-extracting stub can read its own
  overlay.
* **Bounds on everything**: instruction budget (`EmuLimits::max_ticks`),
  resident-page cap, dump size, and an idle window (`EmuLimits::max_idle_ticks`)
  that ends a stub spinning in an anti-emulation loop.

## What it does not do

* **No host access of any kind.** No syscalls, no filesystem, no network, no
  process or thread creation. The only file that resolves is the one you passed
  in, read-only. Malware here is *interpreted*, never executed.
* **No virtualizing protectors.** VMProtect, Themida and Enigma translate the
  functions they protect to a private bytecode at build time; those never
  exist as native code in memory, so there is nothing for an emulator to
  capture. For Themida's whole-program protection without virtualized
  functions, public unpackers recover the entry point and the imports; exav
  does not run such a stub.
* **No `unsafe`.** `#![forbid(unsafe_code)]`: every access is bounds-checked and
  every stop is a value, not a panic.

## Licence

MIT. Full documentation: [exav.org](https://exav.org/subprojects/exav-pe-emu/).
