//! The driver: run a packer stub under the interpreter and capture the image
//! it rebuilds.
//!
//! ## When to stop and take the picture
//!
//! Every runtime packer, whatever it compresses with, ends the same way: it
//! finishes writing the original image into memory and transfers control to the
//! original entry point. That transfer is the moment the payload exists in the
//! clear, and it has a signature the emulator can recognise without knowing
//! anything about the packer:
//!
//! > execution arrives, by a jump of the stub's, at an address inside the
//! > image, in a **different section** from the ones the stub has been running
//! > in, on a page **the stub itself wrote**.
//!
//! Both halves matter. "Different section" alone would fire on the stub calling
//! a helper; "written page" alone would fire on the stub's own scratch data. A
//! page that the stub produced *and* then executed is the original code. The
//! stub's sections are those it ran a few dozen instructions in from the file's
//! own bytes, not simply the entry point's section; and an exception handler
//! the stub decompressed along with the program is entered without a jump, so
//! neither entering it nor running it counts.
//!
//! ## When the stub does not get there
//!
//! Stubs defend themselves, and some will not run to completion here: an
//! instruction the interpreter does not implement, a Windows API it does not
//! provide, a deliberate fault. That is reported, not hidden, and if the run
//! still rewrote a meaningful part of the image, the partial reconstruction is
//! offered separately from a clean one, because a half-decompressed image is
//! worth scanning but is not the same claim as "this is the original program".
//!
//! ## Exceptions
//!
//! Faults are delivered to the stub's own SEH chain rather than ending the run,
//! because throwing an exception at itself and continuing from the handler is a
//! standard anti-emulation move (PESpin, Yoda's Protector, tElock). The
//! emulator builds the `EXCEPTION_RECORD` and `CONTEXT` on the stack, calls the
//! handler, and resumes from the context the handler leaves behind, including
//! any registers or instruction pointer it edited, which is exactly the
//! mechanism those stubs are using.
//!
//! ## TLS callbacks
//!
//! The Windows loader runs a module's TLS callbacks before its entry point, so
//! a packer can hide its unpacking there to defeat a tool that starts at the
//! entry point. The driver does the same: it sets up the static TLS block,
//! writes the index to `AddressOfIndex`, points the TEB's
//! `ThreadLocalStoragePointer` at it, then calls each callback as
//! `cb(image_base, DLL_PROCESS_ATTACH, 0)`, re-reading the callback array after
//! each one as the loader does (a callback may extend it). Only then does it
//! start at the entry point. The directory layout, the TEB+0x2C TLS array and
//! the callback prototype are as Microsoft's PE Format specification gives them
//! (section "The .tls Section"). A callback that faults or raises goes through the
//! same SEH machinery as the stub. If nothing handles it, or a callback runs
//! past its slice of the budget, or the callback count cap is hit, the TLS
//! phase is abandoned and execution proceeds to the entry point rather than
//! ending the run: the payload is still worth trying to recover from there.

use crate::cpu::{Cpu, EAX, EBP, EBX, ESP, Stop};
use crate::image::PeImage;
use crate::mem::{Fault, Mem, PAGE_SIZE};
use crate::win::{ApiEffect, BULK_BYTES_PER_TICK, Env, INITIAL_ESP, TEB_BASE};

/// Windows exception codes the emulator can raise.
const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xc000_001d;
const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xc000_0094;
const STATUS_INTEGER_OVERFLOW: u32 = 0xc000_0095;
const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xc000_0096;
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;

/// Size of the x86 `CONTEXT` structure.
const CONTEXT_SIZE: u32 = 0x2cc;
/// Size of `EXCEPTION_RECORD`.
const EXC_RECORD_SIZE: u32 = 0x50;

/// How much of the image a run that never reached an entry point must have
/// rewritten before its partial reconstruction is worth reporting.
const MIN_PARTIAL_DIRTY: u64 = 64 * 1024;

/// How much of the image must have been rebuilt before a jump into it can be
/// the original entry point. Obfuscated programs (not packed ones) write a
/// jump table into another section and transfer through it after a few hundred
/// instructions; without a floor, that is indistinguishable from an unpack.
const MIN_UNPACK_DIRTY: u64 = 32 * 1024;

/// How many distinct pages a run must write within one idle window
/// ([`EmuLimits::max_idle_ticks`]) to count as still unpacking. A sweep over a
/// destination lights up far more than this; a spin loop hammering one address
/// lights up one.
const MIN_WRITE_SPREAD: u32 = 6;

/// How many calls to unimplemented exports a run may make before it is treated
/// as no longer following the program. Each one leaves the stack potentially
/// skewed, so a run that makes many of them is not executing anything real.
const MAX_UNIMPLEMENTED_CALLS: u32 = 64;

/// Most TLS callbacks a run will invoke before giving up on the rest and
/// starting the entry point. A real image has one or two; a hostile directory
/// can name far more, or point its array at itself.
const MAX_TLS_CALLBACKS: u32 = 64;

/// Fraction of the whole instruction budget any single TLS callback may spend.
/// A callback is bounded so a stub cannot park the emulator in one forever, but
/// generously, since a packer that unpacks from a callback does real work there.
const TLS_CALLBACK_BUDGET_DIVISOR: u64 = 8;

/// Largest static TLS block the loader will build, so a crafted
/// `SizeOfZeroFill` cannot demand an arbitrary allocation.
const MAX_TLS_BLOCK: u32 = 1 << 20;

/// `DLL_PROCESS_ATTACH`, the reason a TLS callback and `DllMain` receive at
/// process start.
const DLL_PROCESS_ATTACH: u32 = 1;

/// Everything that bounds a run.
///
/// This is the sandbox's contract. The emulator follows control flow supplied
/// by the file being scanned (the one place in exav where hostile input
/// decides what executes next rather than what gets parsed), so every way a
/// run can end is a number here, and a run that hits any of them stops and
/// reports rather than continuing on a guess.
///
/// An embedder should set these deliberately. [`Default`] suits one sample on
/// its own, and its two step budgets are the scanner's. exav's scan path also
/// caps a run at what is left of its scan-wide step budget, and sets tighter
/// page and dump caps (64 MiB and 32 MiB), since there the emulator is one
/// stage among many and a stub that misbehaves should cost little. A triage
/// tool that wants to watch a single sample to its conclusion may want larger
/// budgets still, and `trace` on.
///
/// The bounds are independent, and a stub defeats the emulator by reaching any
/// one of them. Raising a single limit rarely changes an outcome on its own.
pub struct EmuLimits {
    /// Instruction budget. A `rep` counts its iterations, so this bounds work,
    /// not instruction *count*: a stub cannot buy time with one long `rep`.
    pub max_ticks: u64,
    /// How long a run may go without writing a page it has not written before
    /// (in ticks). A slow but genuine decompressor produces output steadily and
    /// never trips it; a spin loop is cut off after this many ticks. A run it
    /// ends is reported through [`Report::stop`] and [`Report::idle_stop`].
    /// `u64::MAX` disables it.
    pub max_idle_ticks: u64,
    /// Resident-page cap for the whole address space.
    pub max_pages: usize,
    /// Largest dump to build.
    pub max_dump: usize,
    /// Most bytes the images found in allocated memory may come to together
    /// ([`Report::extra`]). Allocations can overlap, so the page cap does not
    /// bound them.
    pub max_payload_bytes: u64,
    /// How much of the image must have been rebuilt before a jump into it can
    /// be the original entry point (`MIN_UNPACK_DIRTY`).
    pub min_unpack_dirty: u64,
    /// How much must have been rebuilt before a run that never reached an entry
    /// point reports its partial reconstruction (`MIN_PARTIAL_DIRTY`).
    pub min_partial_dirty: u64,
    /// Record the instructions leading up to the stop. Off on the scan path
    /// (it costs a formatted string per instruction); the triage tool turns it
    /// on, and it is the difference between "faulted at 0x2f4e0" and knowing
    /// which instruction computed that address.
    pub trace: bool,
}

impl Default for EmuLimits {
    fn default() -> Self {
        Self {
            // Enough for a multi-megabyte image through a byte-at-a-time
            // decompressor, and small enough that a stub which loops forever
            // costs a bounded amount of CPU.
            max_ticks: crate::DEFAULT_MAX_STUB_STEPS,
            max_idle_ticks: crate::DEFAULT_MAX_IDLE_STEPS,
            // 192 MiB of emulated memory.
            max_pages: 48 * 1024,
            max_dump: 64 << 20,
            max_payload_bytes: 192 << 20,
            min_unpack_dirty: MIN_UNPACK_DIRTY,
            min_partial_dirty: MIN_PARTIAL_DIRTY,
            trace: false,
        }
    }
}

/// How many instructions the trace keeps.
const TRACE_LEN: usize = 48;

/// The image a stub rebuilt.
#[derive(Debug)]
pub struct Unpacked {
    /// The reconstructed PE, in memory layout.
    pub data: Vec<u8>,
    /// Entry point of the recovered program, as an RVA.
    pub oep_rva: u32,
    /// Whether the stub actually transferred control to it. False means the run
    /// stopped early and this is what had been rebuilt by then.
    pub reached_oep: bool,
    /// The slots of `data` that hold the address of an export, in order of
    /// RVA, each with the four bytes the file has there.
    pub bound: Vec<(u32, [u8; 4])>,
}

/// What ended a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The stub transferred control to the program it rebuilt, in its own
    /// image or in memory it allocated.
    ReachedStart,
    /// The stub called `ExitProcess` or returned to the loader.
    Exited,
    /// [`EmuLimits::max_ticks`].
    Steps,
    /// [`EmuLimits::max_idle_ticks`].
    Idle,
    /// [`EmuLimits::max_pages`].
    Memory,
    /// An instruction the emulator does not run, or bytes that are none.
    Instruction,
    /// Too many calls to Windows functions the emulator does not implement.
    Call,
    /// A fault or an exception nothing handled.
    Fault,
    /// Nothing ran: not a 32-bit PE, or one that could not be set up.
    NotRun,
}

/// Outcome of one emulation, including the diagnostics that make a stub which
/// did *not* unpack actionable.
#[derive(Debug)]
pub struct Report {
    pub unpacked: Option<Unpacked>,
    /// Why the run ended, in a form fit for a log line.
    pub stop: String,
    /// The same, for a caller to decide on.
    pub end: End,
    pub ticks: u64,
    /// Exports the stub called that the emulator does not implement.
    pub missing_apis: Vec<String>,
    /// Bytes of the image the stub rewrote.
    pub dirty_bytes: u64,
    /// PE images found in memory the stub allocated. Independent of
    /// `unpacked`: a loader that never writes to its own image produces these
    /// and nothing else. Identical images are listed once.
    pub extra: Vec<Vec<u8>>,
    /// An image in allocated memory was left out of `extra` for being larger
    /// than [`EmuLimits::max_dump`].
    pub extra_too_large: bool,
    /// Images were left out of `extra` at [`EmuLimits::max_payload_bytes`], or
    /// once collecting them had cost as many ticks as a run may.
    pub extra_cut: bool,
    /// The last instructions executed, when tracing was on.
    pub tail: Vec<String>,
    /// Every Windows call the run made, when tracing was on.
    pub api_calls: Vec<String>,
    /// An x87 instruction outside the emulated subset was skipped.
    ///
    /// Comparisons and transcendentals are not emulated. A stub that computed
    /// with them reached its result by a path this run did not follow, so
    /// whatever it produced afterwards rests on registers that were never
    /// updated. The dump is still offered (it is usually still the payload),
    /// but a caller weighing how much to trust it, or triaging why an unpack
    /// came out wrong, needs to know the arithmetic was incomplete.
    pub fpu_approximated: bool,
    /// The page cap ([`EmuLimits::max_pages`]) refused a page the run asked for,
    /// or ended it at the cap, or an image the stub rebuilt was left out for
    /// being larger than [`EmuLimits::max_dump`]. A run that did not reach the
    /// original entry point may have stopped short because of it, not because
    /// of the stub.
    pub out_of_pages: bool,
    /// The idle window ([`EmuLimits::max_idle_ticks`]) ended the run.
    pub idle_stop: bool,
    /// The stub wrote every page of the sections it was filling: the sections
    /// that have no data in the file and in which it wrote a page. False when
    /// it wrote none, so nothing is known to be rebuilt. An unpacked image
    /// leaves pages unwritten that hold zeros (a section's uninitialized data,
    /// a dropped relocation table), so a run can end whole with this false;
    /// what it settles is that a run that ends idle with it true lost nothing.
    pub filled: bool,
}

/// Run the stub of `file` and report what it produced.
pub fn unpack(file: &[u8], limits: &EmuLimits) -> Report {
    let mut report = Report {
        unpacked: None,
        stop: String::new(),
        end: End::NotRun,
        ticks: 0,
        missing_apis: Vec::new(),
        dirty_bytes: 0,
        extra: Vec::new(),
        extra_too_large: false,
        extra_cut: false,
        tail: Vec::new(),
        api_calls: Vec::new(),
        fpu_approximated: false,
        out_of_pages: false,
        idle_stop: false,
        filled: false,
    };
    let Some(image) = PeImage::parse(file) else {
        report.stop = "not a 32-bit PE".to_string();
        return report;
    };
    let mut mem = Mem::new(limits.max_pages);
    if image.map_into(file, &mut mem).is_err() {
        report.stop = "image does not fit the page budget".to_string();
        report.out_of_pages = mem.out_of_pages();
        return report;
    }
    let mut env = match Env::new(&mut mem, image.base, image.size_of_image, file) {
        Ok(e) => e,
        Err(_) => {
            report.stop = "environment does not fit the page budget".to_string();
            report.out_of_pages = mem.out_of_pages();
            return report;
        }
    };

    env.trace = limits.trace;
    env.max_ticks = limits.max_ticks;

    // The loader binds imports before the entry point runs; the stub calls
    // through those slots straight away. The work starts the tick count.
    let (dir_rva, dir_size) = image.import_dir;
    let _ = env.bind_imports(&mut mem, image.base, dir_rva, dir_size);

    let mut cpu = Cpu::new();
    cpu.fs_base = TEB_BASE;
    let process_return = env.process_return();
    let seh_return = env.seh_return();
    let tls_return = env.tls_return();
    let image_end = image.base.saturating_add(image.size_of_image);

    // The loader runs TLS callbacks before the entry point. Set the static TLS
    // block up and queue the callbacks; if there are none, start at the entry
    // point straight away. `tls_cb_array` is the VA of the callback array, re-
    // read before each call because a callback can grow it.
    let tls_cb_array = setup_tls(&image, &mut env, &mut mem);
    image.protect_headers(&mut mem);
    // Binding the imports and the TLS index wrote into the image; that is the
    // loader's work, not the stub's, so it is part of the baseline too.
    mem.clear_dirty(image.base, image.size_of_image);
    mem.watch(image.base, image.size_of_image);
    let mut tls_next: u32 = 0;
    let mut tls_calls: u32 = 0;
    let mut in_tls = false;
    // Per-callback slice of the budget; a callback that outruns it is abandoned.
    let tls_callback_budget = limits.max_ticks / TLS_CALLBACK_BUDGET_DIVISOR;
    let mut ticks: u64 = env.take_bulk_bytes() / BULK_BYTES_PER_TICK;
    let mut tls_deadline: u64 = ticks.saturating_add(tls_callback_budget);

    let start_ok = match tls_cb_array.and_then(|a| next_tls_callback(&mut mem, a, 0, &image)) {
        Some(cb) => {
            in_tls = true;
            tls_next = 1;
            tls_calls = 1;
            enter_tls_callback(&mut cpu, &mut mem, cb, image.base, tls_return).is_ok()
        }
        None => start_entry(&mut cpu, &mut mem, &image, process_return).is_ok(),
    };
    if !start_ok {
        report.stop = "stack is not mapped".to_string();
        report.out_of_pages = mem.out_of_pages();
        return report;
    }

    // Instructions run in each section from pages that held the file's own
    // bytes when first run (the stub, not what it produced). `run_sec` is the
    // section to credit while execution stays on `run_page`, so a page is
    // looked up only when execution moves to another.
    let mut ran_in: Vec<u64> = vec![0; image.sections.len()];
    let mut run_page: u32 = u32::MAX;
    let mut run_sec: Option<usize> = None;

    // A program smaller than the floor cannot rebuild that much: for such an
    // image half of it is what a jump into it has to find rewritten.
    let unpack_floor = limits
        .min_unpack_dirty
        .min(u64::from(image.size_of_image) / 2);
    // Address of the instruction run last.
    let mut last_eip: u32 = 0;
    let seh_nested = env.seh_nested();
    let mut seh = SehState {
        seh_return,
        seh_nested,
        ..Default::default()
    };
    let mut oep: Option<u32> = None;
    let mut unimplemented_calls = 0u32;
    let mut faulted_api_calls = 0u32;
    let mut progress_deadline: u64 = ticks.saturating_add(limits.max_idle_ticks);
    let mut idle_stop = false;
    let stop_reason: String;
    let mut end = End::Fault;
    let mut trace: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut recheck: Vec<u64> = vec![0; image.sections.len() + 1];

    loop {
        if ticks >= limits.max_ticks {
            stop_reason = format!("instruction budget ({} ticks) exhausted", limits.max_ticks);
            end = End::Steps;
            break;
        }
        // A stub that is unpacking writes pages continuously. One that has not
        // touched a new page in millions of instructions is spinning (an
        // anti-emulation delay loop, or a decompressor that lost its way), and
        // running it to the full budget only spends scan time to reach the same
        // place. Checked on a coarse interval so the check itself is free.
        if ticks >= progress_deadline {
            if mem.take_write_spread() < MIN_WRITE_SPREAD {
                stop_reason = format!("no progress in {} ticks", limits.max_idle_ticks);
                idle_stop = true;
                end = End::Idle;
                break;
            }
            progress_deadline = ticks.saturating_add(limits.max_idle_ticks);
        }
        // A TLS callback that outran its slice of the budget. Abandon the rest
        // of the TLS phase and start the entry point with what it produced.
        if in_tls && ticks >= tls_deadline {
            in_tls = false;
            if start_entry(&mut cpu, &mut mem, &image, process_return).is_err() {
                stop_reason = "stack is not mapped".to_string();
                break;
            }
            continue;
        }
        let eip = cpu.eip;

        if in_tls && eip == tls_return {
            ticks += 1;
            // A callback returned. The loader re-reads the array because a
            // callback may have appended to it; take the next entry if there is
            // one and the count cap allows, otherwise the TLS phase is done.
            let next = if tls_calls < MAX_TLS_CALLBACKS {
                tls_cb_array.and_then(|a| next_tls_callback(&mut mem, a, tls_next, &image))
            } else {
                None
            };
            match next {
                Some(cb) => {
                    tls_next += 1;
                    tls_calls += 1;
                    tls_deadline = ticks.saturating_add(tls_callback_budget);
                    if enter_tls_callback(&mut cpu, &mut mem, cb, image.base, tls_return).is_err() {
                        stop_reason = "stack is not mapped".to_string();
                        break;
                    }
                }
                None => {
                    in_tls = false;
                    if start_entry(&mut cpu, &mut mem, &image, process_return).is_err() {
                        stop_reason = "stack is not mapped".to_string();
                        break;
                    }
                }
            }
            continue;
        }

        if eip == process_return {
            stop_reason = "the stub returned to the loader".to_string();
            end = End::Exited;
            break;
        }
        if eip == seh_return || eip == seh_nested {
            // Charged like any other step. Dispatching a handler runs no
            // instruction, so an SEH chain that keeps returning here would
            // otherwise advance neither the tick budget nor the progress
            // window: a loop the emulator cannot see itself taking.
            ticks += 1;
            if eip == seh_nested {
                // ExceptionContinueSearch: the nested record only watches.
                cpu.regs[EAX] = 1;
            }
            match seh.handler_returned(&mut cpu, &mut mem) {
                Ok(SehOutcome::Resumed) => continue,
                Ok(SehOutcome::TryNext) => match seh.dispatch_next(&mut cpu, &mut mem) {
                    Ok(true) => continue,
                    Ok(false) | Err(_) => {
                        if in_tls && abandon_tls(&mut cpu, &mut mem, &image, process_return) {
                            in_tls = false;
                            continue;
                        }
                        stop_reason = "no exception handler accepted the fault".to_string();
                        break;
                    }
                },
                Err(_) => {
                    stop_reason = "exception handler left an unreadable context".to_string();
                    break;
                }
            }
        }
        if env.is_trap(eip) {
            // Where the call came from, in case servicing it faults: the return
            // address is still on the stack at this point.
            let call_esp = cpu.regs[ESP];
            match env.call(&mut cpu, &mut mem) {
                Ok(ApiEffect::Continue) => {
                    // One tick for the call, plus what the work it did comes
                    // to: `memcpy` and friends copy up to 64 MiB per call.
                    ticks += 1 + env.take_bulk_bytes() / BULK_BYTES_PER_TICK;
                    continue;
                }
                Ok(ApiEffect::Exit) => {
                    stop_reason = "the stub called ExitProcess".to_string();
                    end = End::Exited;
                    break;
                }
                Ok(ApiEffect::Unimplemented) => {
                    // Continue, but remember: the stack may now be skewed by
                    // whatever a stdcall callee would have removed.
                    ticks += 1;
                    unimplemented_calls += 1;
                    if unimplemented_calls > MAX_UNIMPLEMENTED_CALLS {
                        stop_reason = format!(
                            "too many unimplemented exports ({})",
                            env.missing_apis.last().cloned().unwrap_or_default()
                        );
                        end = End::Call;
                        break;
                    }
                    continue;
                }
                Err(Stop::Fault(_)) => {
                    // The stub passed a pointer that does not resolve: a
                    // buffer it never allocated, a string built from a value
                    // this environment answered differently. On Windows that is
                    // a failed call, not a dead process: the API returns an
                    // error and the program carries on, often down a fallback
                    // path that unpacks perfectly well. Return failure and
                    // resume at the caller.
                    let ret = mem.read_u32(call_esp).unwrap_or(0);
                    if ret == 0 || !mem.is_mapped(ret, 1) {
                        stop_reason = "an API call faulted with no way back".to_string();
                        break;
                    }
                    cpu.regs[EAX] = 0;
                    // A failed call still removes its arguments: MEW ends its
                    // import loop on a name that does not resolve and returns
                    // to the program through what is left on the stack.
                    cpu.regs[ESP] = call_esp
                        .wrapping_add(4)
                        .wrapping_add(env.argument_bytes(eip));
                    cpu.eip = ret;
                    ticks += 1 + env.take_bulk_bytes() / BULK_BYTES_PER_TICK;
                    faulted_api_calls += 1;
                    if faulted_api_calls > MAX_UNIMPLEMENTED_CALLS {
                        stop_reason = "too many API calls faulted".to_string();
                        break;
                    }
                    continue;
                }
                Err(e) => {
                    stop_reason = format!("fault servicing an API call: {e:?}");
                    break;
                }
            }
        }

        // The tail transfer: into the image, into a different section from the
        // stub's, onto a page the stub wrote, by a jump from the stub.
        //
        // The conditions are ordered cheapest-first: the watched-range count is
        // a field read, and until the stub has rebuilt `min_unpack_dirty` no
        // jump can be the entry point, so most steps (every spinner, every
        // stub that faults early) never reach the section lookup or the dirty
        // hash probe. Reordering is semantics-preserving: every condition is
        // side-effect free except `rebuilt`, which stays last under the same
        // call conditions as before (so its recheck throttle behaves identically).
        if oep.is_none()
            && mem.watched_dirty_bytes() >= unpack_floor
            && eip >= image.base
            && eip < image_end
            && mem.is_dirty(eip)
            && !seh.landing
        {
            let rva = eip - image.base;
            let sec = image.section_of(rva);
            // The transfer has to cross into another SECTION than the stub's,
            // not merely onto a page the stub wrote and never executed. The
            // page-level rule is the tempting one and it is wrong: a stub that
            // relocates its own decompressor to a fresh page and jumps there
            // satisfies it, which PEtite does within ten thousand instructions
            // of starting. The run then stops at what only looks like an entry
            // point and dumps a *half-decompressed* image. Stopping late and
            // dumping everything beats stopping at the first plausible-looking
            // jump. The stub's sections are the ones it ran in (`ran_in`), not
            // the entry point's: NsPack's entry point is a `jmp` out of the
            // section that holds the program.
            //
            // And the jump has to come from the stub. A packer decompresses
            // its exception handler along with the program, so control lands on
            // a rebuilt page without any jump, and then runs on there: neither
            // the landing nor anything the handler runs is the program starting.
            if !sec.is_some_and(|i| ran_in[i] >= STUB_RUN_INSNS)
                && comes_from_stub(&image, &mut mem, &ran_in, last_eip)
                && rebuilt(&image, sec, &mut mem, &mut recheck, ticks)
            {
                oep = Some(rva);
                stop_reason = format!("reached the original entry point at RVA {rva:#x}");
                end = End::ReachedStart;
                break;
            }
        }

        // A loader that lays the program out in memory it allocated, not in
        // its own image, ends the same way: by entering its entry point. Looked
        // at once a page, on the first instruction run from it.
        if oep.is_none()
            && eip >> 12 != last_eip >> 12
            && !(image.base..image_end).contains(&eip)
            && !mem.has_run(eip)
        {
            if env.is_placed_program_entry(&mut mem, last_eip, eip) {
                stop_reason = "reached the entry point of a program placed in memory".to_string();
                end = End::ReachedStart;
                break;
            }
            ticks += env.take_bulk_bytes() / BULK_BYTES_PER_TICK;
        }

        if limits.trace {
            if trace.len() == TRACE_LEN {
                trace.pop_front();
            }
            trace.push_back(disassemble(&cpu, &mut mem));
        }

        // An instruction breakpoint is taken before the instruction runs.
        if cpu.dr7 & 0xff != 0 && !cpu.rf {
            let hit = cpu.instruction_breakpoints();
            if hit != 0 {
                ticks += 1;
                cpu.dr6 = 0xffff_0ff0 | hit;
                match seh.raise(&mut cpu, &mut mem, STATUS_SINGLE_STEP, eip, None) {
                    Ok(true) => continue,
                    _ if in_tls && abandon_tls(&mut cpu, &mut mem, &image, process_return) => {
                        in_tls = false;
                        continue;
                    }
                    _ => {
                        stop_reason = "hardware breakpoint with no handler".to_string();
                        break;
                    }
                }
            }
        }

        // The trap flag has to be sampled *before* the instruction: setting it
        // with `popfd` does not trap on the `popfd` itself, only after the one
        // that follows.
        let stepping = cpu.tf;

        match cpu.step(&mut mem) {
            Ok(t) => {
                ticks += t;
                last_eip = eip;
                seh.landing = false;
                cpu.rf = false;
                // After the step, because that is when a page's first fetch
                // settles whether it holds produced code.
                if eip >> 12 != run_page {
                    run_page = eip >> 12;
                    run_sec =
                        if eip >= image.base && eip < image_end && !mem.runs_produced_code(eip) {
                            image.section_of(eip - image.base)
                        } else {
                            None
                        };
                }
                if let Some(i) = run_sec {
                    ran_in[i] += 1;
                }
                if stepping && cpu.tf {
                    // Single-step exception, delivered to the stub's own
                    // handler as the processor would, at the instruction that
                    // comes next. The flag is cleared for the handler's own
                    // execution; whether it comes back on is up to the context
                    // the handler returns.
                    cpu.tf = false;
                    let next = cpu.eip;
                    match seh.raise(&mut cpu, &mut mem, STATUS_SINGLE_STEP, next, None) {
                        Ok(true) => continue,
                        _ if in_tls && abandon_tls(&mut cpu, &mut mem, &image, process_return) => {
                            in_tls = false;
                        }
                        _ => {
                            stop_reason = "single-step exception with no handler".to_string();
                            break;
                        }
                    }
                }
            }
            Err(Stop::Fault(f)) if env.grow_stack(&mut mem, f.addr) => {
                // The stack grew into its guard region, which on Windows just
                // commits another page. Retry the instruction.
                ticks += 1 + cpu.take_partial_ticks();
                continue;
            }
            Err(stop) => {
                ticks += 1 + cpu.take_partial_ticks();
                // Deliver the fault to the stub's own handler chain; only if
                // nothing accepts it does the run end.
                let code = exception_code(&stop);
                let access = match stop {
                    Stop::Fault(f) => Some(f),
                    _ => None,
                };
                match code.and_then(|c| seh.raise(&mut cpu, &mut mem, c, eip, access).ok()) {
                    Some(true) => continue,
                    _ if in_tls
                        && code.is_some()
                        && abandon_tls(&mut cpu, &mut mem, &image, process_return) =>
                    {
                        in_tls = false;
                    }
                    _ => {
                        stop_reason = describe(&stop);
                        if matches!(stop, Stop::Invalid(_) | Stop::Unsupported(..)) {
                            end = End::Instruction;
                        }
                        break;
                    }
                }
            }
        }
        if mem.at_capacity() {
            mem.note_out_of_pages();
            stop_reason = "emulated memory budget exhausted".to_string();
            end = End::Memory;
            break;
        }
    }

    report.ticks = ticks;
    report.out_of_pages = mem.out_of_pages();
    report.stop = stop_reason;
    report.end = end;
    report.fpu_approximated = cpu.fpu_approximated;
    report.missing_apis = std::mem::take(&mut env.missing_apis);
    report.tail = trace.into_iter().collect();
    report.api_calls = std::mem::take(&mut env.api_log);

    // How much of the image the stub rewrote: the measure of whether anything
    // was actually reconstructed.
    //
    // Counted in pages rather than walked by address: `ImageBase` has no upper
    // bound in the header, so `base + SizeOfImage` can pass 4 GiB, `image_end`
    // saturates, and a `u32` cursor stepping toward it wraps to zero and never
    // arrives. This runs after the emulation loop, where the tick budget, the
    // progress window and the page cap are all already spent: a loop that does
    // not end here does not end at all.
    let mut dirty = 0u64;
    let pages = (u64::from(image_end) - u64::from(image.base)) / PAGE_SIZE as u64;
    for i in 0..pages {
        let page = (u64::from(image.base) + i * PAGE_SIZE as u64) as u32;
        if mem.is_dirty(page) {
            dirty += PAGE_SIZE as u64;
        }
    }
    report.dirty_bytes = dirty;
    report.idle_stop = idle_stop;
    report.filled = filled_whole(&image, &mem);

    // Images the stub built in memory it allocated. These are collected whether
    // or not the stub also rewrote its own image, because a loader that unfolds
    // the payload into fresh pages and runs it from there never touches the
    // image at all, and that shape is a dropper, not an edge case.
    let found = allocated_payloads(&env, &mut mem, limits, file);
    report.ticks = report.ticks.saturating_add(found.ticks);
    report.extra = found.images;
    report.extra_too_large = found.too_large;
    report.extra_cut = found.cut;
    // What the stub resolved the imports of those, and of its own image, to
    // is an address of the emulator's: a table that names the exports is
    // written for each.
    let exports = env.exports_between();
    let write_imports = |image: &mut Vec<u8>| {
        crate::rebuild::imports(image, &|addr| env.export_at(addr), exports, limits.max_dump)
    };
    for payload in &mut report.extra {
        write_imports(payload);
    }

    // A run that stopped early having rewritten a page or two rebuilt nothing:
    // that is a stub that faulted on its way in, and dumping its image would
    // hand the scanner the packed file back under a name that says "unpacked".
    if dirty == 0 || (oep.is_none() && dirty < limits.min_partial_dirty) {
        return report;
    }

    let entry = oep.unwrap_or(image.entry_rva);
    let Some(mut data) = image.dump(&mut mem, file, entry, limits.max_dump) else {
        // The stop still reads "reached the original entry point", which without
        // this would leave a triager looking for a file that was never written.
        // Say which gate dropped it.
        if image.dump_len() > limits.max_dump {
            report.out_of_pages = true;
            report.stop = format!("{}, but the dump exceeded max_dump", report.stop);
        } else {
            report.stop = format!("{}, but its headers do not fit a dump", report.stop);
        }
        return report;
    };
    let bound = crate::rebuild::bound_slots(&data, &|addr| env.export_at(addr), exports)
        .into_iter()
        .map(|(rva, _)| (rva, image.loaded_bytes(file, rva)))
        .collect();
    write_imports(&mut data);
    report.unpacked = Some(Unpacked {
        data,
        oep_rva: entry,
        reached_oep: oep.is_some(),
        bound,
    });
    report
}

/// Whether the stub wrote every page of the sections it was filling (see
/// [`Report::filled`]).
fn filled_whole(image: &PeImage, mem: &Mem) -> bool {
    let mut filling = false;
    for s in image.sections.iter().filter(|s| s.raw_size == 0) {
        let pages = u64::from(s.vsize).div_ceil(PAGE_SIZE as u64);
        let first = u64::from(image.base) + u64::from(s.vaddr);
        let mut written = 0u64;
        for i in 0..pages {
            let at = first + i * PAGE_SIZE as u64;
            written += u64::from(u32::try_from(at).is_ok_and(|at| mem.is_dirty(at)));
        }
        if written != 0 {
            if written != pages {
                return false;
            }
            filling = true;
        }
    }
    filling
}

/// Where EBP points when the run enters the file's code: above the return
/// address and the arguments, in what would be the caller's frame.
const INITIAL_EBP: u32 = INITIAL_ESP + 0x20;

/// Windows calls a program's entry point from a function that has a frame
/// (`BaseThreadInitThunk`), so EBP is a stack address and `[ebp]`, `[ebp+4]`
/// hold the saved EBP and a return address. A stub with no frame of its own
/// writes its locals below that EBP.
fn caller_frame(cpu: &mut Cpu, mem: &mut Mem, return_to: u32) -> Result<(), Fault> {
    mem.write_u32(INITIAL_EBP, 0)?;
    mem.write_u32(INITIAL_EBP + 4, return_to)?;
    cpu.regs[EBP] = INITIAL_EBP;
    Ok(())
}

/// Point the CPU at the entry point with the stack a thread starts with: EBX at
/// the PEB, EBP at the caller's frame, and a return address (plus `DllMain`'s
/// three arguments for a DLL).
fn start_entry(
    cpu: &mut Cpu,
    mem: &mut Mem,
    image: &PeImage,
    process_return: u32,
) -> Result<(), ()> {
    cpu.eip = image.base.wrapping_add(image.entry_rva);
    cpu.regs[ESP] = INITIAL_ESP;
    cpu.regs[EBX] = crate::win::PEB_BASE;
    caller_frame(cpu, mem, process_return).map_err(|_| ())?;
    // A DLL is entered as `DllMain(hinstDLL, DLL_PROCESS_ATTACH, NULL)`. Those
    // three arguments have to be on the stack: a packed DLL's stub reads them,
    // and without them it faults on its first instruction.
    let pushed = if image.is_dll {
        cpu.push32(mem, 0)
            .and_then(|()| cpu.push32(mem, DLL_PROCESS_ATTACH))
            .and_then(|()| cpu.push32(mem, image.base))
            .and_then(|()| cpu.push32(mem, process_return))
    } else {
        cpu.push32(mem, process_return)
    };
    pushed.map_err(|_| ())
}

/// Leave a TLS callback that raised what nothing handles, for the entry point.
/// The loader catches the exception, so the handlers the callback installed are
/// gone. False when the entry point cannot be started.
fn abandon_tls(cpu: &mut Cpu, mem: &mut Mem, image: &PeImage, process_return: u32) -> bool {
    cpu.tf = false;
    cpu.df = false;
    mem.write_u32(cpu.fs_base, 0xffff_ffff).is_ok()
        && start_entry(cpu, mem, image, process_return).is_ok()
}

/// Enter a TLS callback as `cb(image_base, DLL_PROCESS_ATTACH, 0)`, returning to
/// `tls_return` so the driver can run the next one.
fn enter_tls_callback(
    cpu: &mut Cpu,
    mem: &mut Mem,
    callback: u32,
    image_base: u32,
    tls_return: u32,
) -> Result<(), ()> {
    cpu.regs[ESP] = INITIAL_ESP;
    caller_frame(cpu, mem, tls_return).map_err(|_| ())?;
    cpu.push32(mem, 0) // reserved
        .and_then(|()| cpu.push32(mem, DLL_PROCESS_ATTACH))
        .and_then(|()| cpu.push32(mem, image_base))
        .and_then(|()| cpu.push32(mem, tls_return))
        .map_err(|_| ())?;
    cpu.eip = callback;
    Ok(())
}

/// Set up the static TLS block and return the VA of the callback array, or
/// `None` when the directory is absent, malformed, or points outside the image.
///
/// The `IMAGE_TLS_DIRECTORY32` fields are virtual addresses (the image is mapped
/// at its preferred base, so a VA is `base + RVA`). Every one is bounds-checked
/// against the mapped image before it is dereferenced, since a packed file's TLS
/// directory is attacker-controlled.
fn setup_tls(image: &PeImage, env: &mut Env, mem: &mut Mem) -> Option<u32> {
    let (rva, size) = image.tls_dir;
    if rva == 0 || size < 0x18 {
        return None;
    }
    let image_end = image.base.saturating_add(image.size_of_image);
    let in_image = |va: u32| va >= image.base && va < image_end;
    let td = image.base.wrapping_add(rva);
    if !in_image(td) || !mem.is_mapped(td, 0x18) {
        return None;
    }
    let raw_start = mem.read_u32(td).ok()?;
    let raw_end = mem.read_u32(td + 4).ok()?;
    let index_va = mem.read_u32(td + 8).ok()?;
    let cb_array = mem.read_u32(td + 12).ok()?;
    let zero_fill = mem.read_u32(td + 16).ok()?;

    // The static TLS template: the raw data, then the zero fill. A directory
    // whose raw range is backwards or outside the image contributes no data;
    // the block is still created so `AddressOfIndex` and the TEB are wired up.
    let mut template = Vec::new();
    if raw_end > raw_start && in_image(raw_start) && in_image(raw_end) {
        let len = (raw_end - raw_start).min(MAX_TLS_BLOCK);
        if mem.is_mapped(raw_start, len) {
            template = mem.snapshot(raw_start, len as usize);
        }
    }
    let total = (template.len() as u32)
        .saturating_add(zero_fill)
        .min(MAX_TLS_BLOCK);
    template.resize(total as usize, 0);

    // `AddressOfIndex` must be writable storage inside the image; a directory
    // that points it elsewhere gets no index written, matching a loader that
    // would fault and abandon the module rather than scribble out of bounds.
    let index_va = if index_va != 0 && in_image(index_va) && mem.is_mapped(index_va, 4) {
        index_va
    } else {
        0
    };
    env.install_static_tls(mem, &template, 0, index_va).ok()??;

    if cb_array != 0 && in_image(cb_array) && mem.is_mapped(cb_array, 4) {
        Some(cb_array)
    } else {
        None
    }
}

/// The `idx`-th callback in the array at `cb_array`, if it is present, non-null
/// and points into the image. Re-read every time because a callback can extend
/// the array.
fn next_tls_callback(mem: &mut Mem, cb_array: u32, idx: u32, image: &PeImage) -> Option<u32> {
    let slot = cb_array.wrapping_add(idx.wrapping_mul(4));
    if !mem.is_mapped(slot, 4) {
        return None;
    }
    let cb = mem.read_u32(slot).ok()?;
    let image_end = image.base.saturating_add(image.size_of_image);
    if cb != 0 && cb >= image.base && cb < image_end {
        Some(cb)
    } else {
        None
    }
}

/// Instructions run from the file's own bytes in a section before it counts as
/// the stub's. The entry point's section is not always where the stub is:
/// NsPack's entry is a `jmp` out of the section that holds the program,
/// PECompact's installs a handler that lives in another one. A section the
/// entry point only passes through does not get anywhere near this.
const STUB_RUN_INSNS: u64 = 64;

/// Whether the instruction at `at`, which transferred control, belongs to the
/// stub: it is outside the image, in a section the stub ran in, or on a page
/// the stub never wrote. An instruction on a page it did write, in another
/// section, is the rebuilt program (or a handler it unpacked) running.
fn comes_from_stub(image: &PeImage, mem: &mut Mem, ran_in: &[u64], at: u32) -> bool {
    let Some(rva) = at.checked_sub(image.base) else {
        return true;
    };
    if rva >= image.size_of_image {
        return true;
    }
    image
        .section_of(rva)
        .is_some_and(|i| ran_in[i] >= STUB_RUN_INSNS)
        || !mem.is_dirty(at)
}

/// Whether the section execution just entered was *rebuilt* rather than merely
/// touched.
///
/// Landing on a dirty page in another section is necessary but not sufficient:
/// obfuscated (not packed) programs write a word into a data section and jump
/// through it, which looks identical at one instruction's resolution. What
/// separates the two is bulk: an unpacker rewrites the section it hands
/// control to, so a quarter of that section's pages, at minimum, carry bytes
/// the stub produced.
///
/// `recheck` throttles the scan: a stub that jumps in and out of a section
/// would otherwise pay for a page walk on every crossing.
fn rebuilt(
    image: &PeImage,
    sec: Option<usize>,
    mem: &mut Mem,
    recheck: &mut [u64],
    ticks: u64,
) -> bool {
    const RECHECK_INTERVAL: u64 = 100_000;
    const MAX_PAGES_SCANNED: u32 = 1 << 16;
    let Some(idx) = sec else {
        // Outside every section: nothing to measure, so nothing to claim.
        return false;
    };
    let slot = &mut recheck[idx.min(recheck.len() - 1)];
    if *slot != 0 && ticks < *slot {
        return false;
    }
    *slot = ticks + RECHECK_INTERVAL;

    let s = &image.sections[idx];
    let len = s.vsize.max(s.raw_size).max(image.section_align);
    let pages = (len / PAGE_SIZE as u32).clamp(1, MAX_PAGES_SCANNED);
    let mut dirty = 0u32;
    for p in 0..pages {
        if mem.is_dirty(
            image
                .base
                .wrapping_add(s.vaddr)
                .wrapping_add(p * PAGE_SIZE as u32),
        ) {
            dirty += 1;
        }
    }
    dirty * 4 >= pages
}

/// What [`allocated_payloads`] found, and what it left out.
#[derive(Default)]
struct Payloads {
    images: Vec<Vec<u8>>,
    /// [`Report::extra_too_large`].
    too_large: bool,
    /// [`Report::extra_cut`].
    cut: bool,
    /// What copying the candidates cost.
    ticks: u64,
}

/// Regions the stub allocated that hold a PE image. Some packers rebuild the
/// original program in fresh memory and only then map it over themselves, or
/// never do, and run it from there.
fn allocated_payloads(env: &Env, mem: &mut Mem, limits: &EmuLimits, file: &[u8]) -> Payloads {
    use std::hash::BuildHasher;
    let mut found = Payloads::default();
    // Keyed per run, so a stub cannot make two images collide.
    let keys = std::collections::hash_map::RandomState::new();
    let mut seen = std::collections::HashSet::new();
    let mut held = 0u64;
    for &(base, size) in &env.allocations {
        if size < 0x200 || mem.snapshot(base, 2) != *b"MZ" {
            continue;
        }
        // The PE signature, before copying the region.
        let signature = mem.read_u32(base.saturating_add(0x3c)).unwrap_or(u32::MAX);
        if signature > size - 4 || mem.snapshot(base + signature, 4) != *b"PE\0\0" {
            continue;
        }
        if size as usize > limits.max_dump {
            found.too_large = true;
            continue;
        }
        // Allocations overlap, so copying them is work no page cap bounds.
        if found.ticks >= limits.max_ticks {
            found.cut = true;
            break;
        }
        found.ticks += 1 + u64::from(size) / BULK_BYTES_PER_TICK;
        let mut body = mem.snapshot(base, size as usize);
        if !seen.insert((size, keys.hash_one(&body))) {
            continue;
        }
        let Some(payload) = PeImage::parse(&body) else {
            continue;
        };
        // A stub that reads its own file into memory (Neolite does, and so do
        // most self-extractors) leaves a copy of the input in an allocation.
        // Emitting that as a discovered payload feeds the file back into the
        // unpacker, which finds the same copy again, one nesting level deeper,
        // for as long as the recursion budget lasts.
        let same_prefix = body.len() >= file.len()
            && file.len() >= 0x200
            && body[..file.len().min(0x1000)] == file[..file.len().min(0x1000)];
        if !same_prefix {
            if held + u64::from(size) > limits.max_payload_bytes {
                found.cut = true;
                continue;
            }
            held += u64::from(size);
            // The bytes are memory, as Windows mapped the payload, and its
            // section table still gives file offsets: put the raw pointers
            // where the sections are, as the dump of the stub's own image has.
            payload.lay_out_as_memory(&mut body, payload.entry_rva);
            found.images.push(body);
        }
    }
    found
}

/// One trace line: the instruction at `eip` plus the register state going into
/// it, which is what makes a bad address attributable to the instruction that
/// computed it.
fn disassemble(cpu: &Cpu, mem: &mut Mem) -> String {
    let mut buf = [0u8; 16];
    let n = mem.read_code(cpu.eip, &mut buf);
    // The mnemonic and the operand shapes, not assembly text: what matters when
    // triaging is which instruction ran and where it touched memory, and a
    // formatter would be a second rendering of the same facts to keep correct.
    let mut text = String::new();
    match n
        .checked_sub(1)
        .and_then(|_| exav_x86::decode(&buf[..n], cpu.eip as u64))
    {
        Some(insn) => {
            text = format!("{:?} {:?}", insn.mn, &insn.ops[..insn.op_count()]);
            if insn
                .ops
                .iter()
                .any(|o| matches!(o, exav_x86::Op::Mem { .. } | exav_x86::Op::MemWide { .. }))
            {
                text.push_str(&format!(" ea={:08x}", cpu.effective_address(&insn)));
            }
        }
        None if n == 0 => text.push_str("<unmapped>"),
        None => text.push_str("<undecodable>"),
    }
    format!(
        "{:08x}  {text:<32} eax={:08x} ecx={:08x} edx={:08x} ebx={:08x} esp={:08x} ebp={:08x} esi={:08x} edi={:08x}",
        cpu.eip,
        cpu.regs[0],
        cpu.regs[1],
        cpu.regs[2],
        cpu.regs[3],
        cpu.regs[4],
        cpu.regs[5],
        cpu.regs[6],
        cpu.regs[7],
    )
}

fn describe(stop: &Stop) -> String {
    match stop {
        Stop::Fault(f) => format!(
            "unhandled {} fault at {:#010x}",
            if f.write { "write" } else { "read" },
            f.addr
        ),
        Stop::Invalid(ip) => format!("undecodable instruction at {ip:#010x}"),
        Stop::Unsupported(ip, m) => format!("unimplemented instruction {m:?} at {ip:#010x}"),
        Stop::Interrupt(n) => format!("int {n:#x}"),
        Stop::Privileged(ip) => format!("privileged instruction at {ip:#010x}"),
        Stop::DivideError => "divide error".to_string(),
    }
}

/// The Windows exception a stop corresponds to, for delivery to an SEH handler.
fn exception_code(stop: &Stop) -> Option<u32> {
    Some(match stop {
        Stop::Fault(_) => STATUS_ACCESS_VIOLATION,
        Stop::Invalid(_) => STATUS_ILLEGAL_INSTRUCTION,
        Stop::Interrupt(1) => STATUS_SINGLE_STEP,
        Stop::Interrupt(3) => STATUS_BREAKPOINT,
        // `into` raises overflow, not a privilege fault. A handler that switches
        // on the code takes a different branch for each, and a stub that checks
        // which one it got learns it is not on a real CPU.
        Stop::Interrupt(4) => STATUS_INTEGER_OVERFLOW,
        Stop::Interrupt(_) => STATUS_PRIVILEGED_INSTRUCTION,
        Stop::Privileged(_) => STATUS_PRIVILEGED_INSTRUCTION,
        Stop::DivideError => STATUS_INTEGER_DIVIDE_BY_ZERO,
        // An unimplemented instruction is a gap in the emulator, not something
        // the program did. Handing it to the stub's handler would let a broken
        // emulation masquerade as an anti-debug trick.
        Stop::Unsupported(..) => return None,
    })
}

/// Structured-exception dispatch state, carried across steps because a handler
/// runs as ordinary emulated code and only reports its verdict on return.
#[derive(Default)]
struct SehState {
    /// Where a handler returns to, so the driver regains control.
    seh_return: u32,
    /// Handler of the record linked in front of the chain while a handler runs.
    seh_nested: u32,
    /// Set when control was just handed to a handler: the next instruction
    /// was reached by the exception, not by a jump of the stub's.
    landing: bool,
    /// The exceptions whose handler has not returned, the last one raised
    /// last: a handler can raise one of its own.
    raised: Vec<Raised>,
}

/// An exception being handled.
#[derive(Clone, Copy)]
struct Raised {
    /// Head of the chain when the exception was raised, restored when the
    /// handler returns.
    head: u32,
    /// Registration record currently being tried.
    frame: u32,
    /// Address of the `CONTEXT` handed to the handler.
    context: u32,
    /// Address of the `EXCEPTION_RECORD`.
    record: u32,
}

enum SehOutcome {
    Resumed,
    TryNext,
}

impl SehState {
    /// Drop the exceptions whose handler left without returning: their records
    /// are above it on the stack no more.
    fn drop_left(&mut self, esp: u32) {
        while self.raised.last().is_some_and(|r| r.context < esp) {
            self.raised.pop();
        }
    }

    /// Deliver `code`, raised by the instruction at `at`, to the head of the
    /// thread's exception chain; execution would go on at `cpu.eip`. `access`
    /// is what an access violation touched. Returns false when there is no
    /// handler to run.
    fn raise(
        &mut self,
        cpu: &mut Cpu,
        mem: &mut Mem,
        code: u32,
        at: u32,
        access: Option<Fault>,
    ) -> Result<bool, Stop> {
        let head = mem.read_u32(cpu.fs_base).map_err(Stop::Fault)?;
        if head == 0xffff_ffff || head == 0 || !mem.is_mapped(head, 8) {
            return Ok(false);
        }
        // Build the records below the current stack pointer, leaving room so
        // the handler's own frame cannot overwrite them.
        let mut sp = cpu.regs[ESP] & !0xf;
        sp = sp.wrapping_sub(CONTEXT_SIZE);
        let context = sp;
        sp = sp.wrapping_sub(EXC_RECORD_SIZE);
        let record = sp;
        if !mem.is_mapped(record, CONTEXT_SIZE + EXC_RECORD_SIZE) {
            return Ok(false);
        }

        let mut rec = [0u8; EXC_RECORD_SIZE as usize];
        rec[0..4].copy_from_slice(&code.to_le_bytes());
        rec[12..16].copy_from_slice(&at.to_le_bytes()); // ExceptionAddress
        if let Some(f) = access {
            rec[16..20].copy_from_slice(&2u32.to_le_bytes()); // NumberParameters
            rec[20..24].copy_from_slice(&u32::from(f.write).to_le_bytes());
            rec[24..28].copy_from_slice(&f.addr.to_le_bytes());
        }
        mem.write_bytes(record, &rec).map_err(Stop::Fault)?;
        write_context(cpu, mem, context)?;

        self.drop_left(cpu.regs[ESP]);
        self.raised.push(Raised {
            head,
            frame: head,
            context,
            record,
        });
        cpu.regs[ESP] = record;
        self.enter_handler(cpu, mem)?;
        Ok(true)
    }

    /// Push the handler's four arguments and jump to it.
    fn enter_handler(&mut self, cpu: &mut Cpu, mem: &mut Mem) -> Result<(), Stop> {
        let Some(&Raised {
            head,
            frame,
            context,
            record,
        }) = self.raised.last()
        else {
            return Ok(());
        };
        let handler = mem.read_u32(frame.wrapping_add(4)).map_err(Stop::Fault)?;
        // ntdll runs a handler under a registration record of its own, linked
        // in front of the chain: {Next = the head the exception was raised
        // on, Handler, EstablisherFrame}. A handler that wants the frame it
        // was called for reads it as `[fs:[0]]`, which Petite's does to
        // unwind to its own frame.
        self.landing = true;
        cpu.push32(mem, frame)?;
        cpu.push32(mem, self.seh_nested)?;
        cpu.push32(mem, head)?;
        let record_at = cpu.regs[ESP];
        mem.write_u32(cpu.fs_base, record_at).map_err(Stop::Fault)?;
        cpu.push32(mem, 0)?; // DispatcherContext
        cpu.push32(mem, context)?;
        cpu.push32(mem, frame)?;
        cpu.push32(mem, record)?;
        cpu.push32(mem, self.seh_return)?;
        cpu.eip = handler;
        Ok(())
    }

    /// The handler returned: `eax` carries its disposition.
    fn handler_returned(&mut self, cpu: &mut Cpu, mem: &mut Mem) -> Result<SehOutcome, Stop> {
        self.drop_left(cpu.regs[ESP]);
        let Some(&Raised { head, context, .. }) = self.raised.last() else {
            return Ok(SehOutcome::TryNext);
        };
        // The handler's own record leaves the chain whatever it answers.
        mem.write_u32(cpu.fs_base, head).map_err(Stop::Fault)?;
        match cpu.regs[EAX] {
            // ExceptionContinueExecution: resume from the context, which the
            // handler will usually have edited. Resuming from anything else
            // would discard the edit the handler exists to make.
            0 => {
                read_context(cpu, mem, context)?;
                self.raised.pop();
                Ok(SehOutcome::Resumed)
            }
            _ => Ok(SehOutcome::TryNext),
        }
    }

    /// Walk to the next registration record and run its handler.
    fn dispatch_next(&mut self, cpu: &mut Cpu, mem: &mut Mem) -> Result<bool, Stop> {
        let Some(last) = self.raised.last_mut() else {
            return Ok(false);
        };
        let next = mem.read_u32(last.frame).map_err(Stop::Fault)?;
        if next == 0xffff_ffff || next == 0 || !mem.is_mapped(next, 8) {
            return Ok(false);
        }
        last.frame = next;
        self.enter_handler(cpu, mem)?;
        Ok(true)
    }
}

/// Write the CPU state into an x86 `CONTEXT` at `addr`.
fn write_context(cpu: &Cpu, mem: &mut Mem, addr: u32) -> Result<(), Stop> {
    let mut ctx = vec![0u8; CONTEXT_SIZE as usize];
    let put = |c: &mut Vec<u8>, off: usize, v: u32| {
        c[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    put(&mut ctx, 0x00, 0x0001_0017); // ContextFlags: FULL, DEBUG_REGISTERS
    for (i, &dr) in cpu.dr.iter().enumerate() {
        put(&mut ctx, 0x04 + i * 4, dr); // Dr0..Dr3
    }
    put(&mut ctx, 0x14, cpu.dr6); // Dr6
    put(&mut ctx, 0x18, cpu.dr7); // Dr7
    put(&mut ctx, 0x8c, 0x0000); // SegGs
    put(&mut ctx, 0x90, 0x003b); // SegFs
    put(&mut ctx, 0x94, 0x0023); // SegEs
    put(&mut ctx, 0x98, 0x0023); // SegDs
    put(&mut ctx, 0x9c, cpu.regs[7]); // Edi
    put(&mut ctx, 0xa0, cpu.regs[6]); // Esi
    put(&mut ctx, 0xa4, cpu.regs[3]); // Ebx
    put(&mut ctx, 0xa8, cpu.regs[2]); // Edx
    put(&mut ctx, 0xac, cpu.regs[1]); // Ecx
    put(&mut ctx, 0xb0, cpu.regs[0]); // Eax
    put(&mut ctx, 0xb4, cpu.regs[5]); // Ebp
    put(&mut ctx, 0xb8, cpu.eip); // Eip
    put(&mut ctx, 0xbc, 0x001b); // SegCs
    put(&mut ctx, 0xc0, cpu.eflags()); // EFlags
    put(&mut ctx, 0xc4, cpu.regs[4]); // Esp
    put(&mut ctx, 0xc8, 0x0023); // SegSs
    mem.write_bytes(addr, &ctx).map_err(Stop::Fault)
}

/// Restore the CPU from a `CONTEXT` the handler may have modified.
fn read_context(cpu: &mut Cpu, mem: &mut Mem, addr: u32) -> Result<(), Stop> {
    let get = |mem: &mut Mem, off: u32| mem.read_u32(addr + off).map_err(Stop::Fault);
    cpu.regs[7] = get(mem, 0x9c)?;
    cpu.regs[6] = get(mem, 0xa0)?;
    cpu.regs[3] = get(mem, 0xa4)?;
    cpu.regs[2] = get(mem, 0xa8)?;
    cpu.regs[1] = get(mem, 0xac)?;
    cpu.regs[0] = get(mem, 0xb0)?;
    cpu.regs[5] = get(mem, 0xb4)?;
    cpu.eip = get(mem, 0xb8)?;
    let flags = get(mem, 0xc0)?;
    cpu.set_eflags(flags);
    cpu.rf = flags & (1 << 16) != 0;
    // CONTEXT_DEBUG_REGISTERS: without it the registers stay as they are.
    if get(mem, 0x00)? & 0x0001_0010 == 0x0001_0010 {
        for (off, dr) in (0x04..).step_by(4).zip(cpu.dr.iter_mut()) {
            *dr = get(mem, off)?;
        }
        cpu.dr6 = get(mem, 0x14)?;
        cpu.dr7 = get(mem, 0x18)?;
    }
    cpu.regs[4] = get(mem, 0xc4)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Limits for the hand-written stubs below: they rebuild a few hundred
    /// bytes, where the shipping thresholds are sized for a real unpack of tens
    /// of kilobytes. Both sides are covered: `a_small_rewrite_is_not_an_unpack`
    /// exercises the shipping value.
    fn tiny_limits() -> EmuLimits {
        EmuLimits {
            min_unpack_dirty: 0,
            min_partial_dirty: 0,
            ..Default::default()
        }
    }

    /// Build a packed-looking PE: section 0 (`.text`) is the destination, the
    /// last section holds `stub` and the entry point.
    fn packed_pe(stub: &[u8], payload_rva: u32) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_size = 0xe0usize;
        let sec_table = pe_off + 24 + opt_size;
        let num = 2usize;
        let headers = 0x400usize;
        let stub_raw = headers;
        let mut d = vec![0u8; stub_raw + 0x1000];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        d[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_off + 4;
        d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&(num as u16).to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // entry: section 1
        d[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        // Section 0: the empty destination the stub fills in.
        let s0 = sec_table;
        d[s0..s0 + 5].copy_from_slice(b".text");
        d[s0 + 8..s0 + 12].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualSize
        d[s0 + 12..s0 + 16].copy_from_slice(&payload_rva.to_le_bytes());
        d[s0 + 16..s0 + 20].copy_from_slice(&0u32.to_le_bytes()); // no raw data
        d[s0 + 20..s0 + 24].copy_from_slice(&0u32.to_le_bytes());
        // Section 1: the stub.
        let s1 = sec_table + 40;
        d[s1..s1 + 5].copy_from_slice(b".pack");
        d[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        d[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        d[s1 + 16..s1 + 20].copy_from_slice(&(stub.len() as u32).to_le_bytes());
        d[s1 + 20..s1 + 24].copy_from_slice(&(stub_raw as u32).to_le_bytes());
        d[stub_raw..stub_raw + stub.len()].copy_from_slice(stub);
        d
    }

    /// The loader reads raw data to the end of the file-alignment block.
    #[test]
    fn a_section_is_read_up_to_the_file_alignment() {
        let mut file = packed_pe(&[0x90, 0xc3], 0x1000);
        let raw_size = 0x80 + 24 + 0xe0 + 40 + 16;
        file[raw_size..raw_size + 4].copy_from_slice(&1u32.to_le_bytes());
        let report = unpack(&file, &tiny_limits());
        assert_eq!(report.end, End::Exited, "{}", report.stop);
    }

    /// Eronana's stub sets up no frame and keeps a value below EBP.
    #[test]
    fn a_stub_with_no_frame_finds_the_callers() {
        let stub = [
            0x89, 0x45, 0xfc, // mov [ebp-4], eax
            0x8b, 0x45, 0x04, // mov eax, [ebp+4]
            0xc3, // ret
        ];
        let report = unpack(&packed_pe(&stub, 0x1000), &tiny_limits());
        assert_eq!(report.end, End::Exited, "{}", report.stop);
    }

    /// MEW ends its import loop on a `GetProcAddress` of a name that is not
    /// there, and returns to the program through the stack it leaves.
    #[test]
    fn a_call_that_faults_still_removes_its_arguments() {
        let mut stub = vec![
            0xbf, 0x00, 0x10, 0x40, 0x00, // mov edi, .text
            0xb8, 0x90, 0x90, 0x90, 0xc3, 0xab, // mov eax, ...; stosd
            0x68, 0x00, 0x10, 0x40, 0x00, // push .text
            0x68, 0x00, 0x42, 0xc9, 0x33, // push a name that is nowhere
            0x68, 0x00, 0x00, 0x80, 0x7c, // push kernel32
            0xff, 0x15, 0x60, 0x22, 0x40, 0x00, // call [GetProcAddress]
            0xc3, // ret
        ];
        stub.resize(0x300, 0);
        let mut put = |at: usize, b: &[u8]| stub[at..at + b.len()].copy_from_slice(b);
        put(0x20c, &0x2240u32.to_le_bytes()); // the descriptor's library name
        put(0x210, &0x2260u32.to_le_bytes()); // and its address table
        put(0x240, b"kernel32.dll\0");
        put(0x260, &0x2280u32.to_le_bytes());
        put(0x282, b"GetProcAddress\0");
        let mut file = packed_pe(&stub, 0x1000);
        let opt = 0x80 + 24;
        file[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        file[opt + 104..opt + 108].copy_from_slice(&0x2200u32.to_le_bytes());
        file[opt + 108..opt + 112].copy_from_slice(&40u32.to_le_bytes());

        let report = unpack(&file, &tiny_limits());
        let unpacked = report.unpacked.expect("an image");
        assert!(unpacked.reached_oep, "{}", report.stop);
        assert_eq!(unpacked.oep_rva, 0x1000);
    }

    #[test]
    fn a_stub_that_decrypts_and_jumps_is_unpacked_at_its_entry_point() {
        // The archetype: copy a XOR-encrypted body into .text, then jump to it.
        //   be 00 30 40 00    mov esi, 0x403000   (cipher, in the stub section)
        //   bf 00 10 40 00    mov edi, 0x401000   (destination, .text)
        //   b9 10 00 00 00    mov ecx, 16
        //   ac                lodsb
        //   34 5a             xor al, 0x5a
        //   aa                stosb
        //   e2 fa             loop -6
        //   e9 xx xx xx xx    jmp 0x401000
        let plain: [u8; 16] = *b"ORIGINAL PROGRAM";
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let mut stub = vec![
            0xbe, 0x00, 0x30, 0x40, 0x00, // mov esi, 0x403000
            0xbf, 0x00, 0x10, 0x40, 0x00, // mov edi, 0x401000
            0xb9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 16
            0xac, 0x34, 0x5a, 0xaa, 0xe2, 0xfa, // the copy loop
        ];
        // jmp rel32 to 0x401000 from the instruction after this one.
        let jmp_at = 0x0040_2000u32 + stub.len() as u32;
        let rel = 0x0040_1000u32.wrapping_sub(jmp_at + 5) as i32;
        stub.push(0xe9);
        stub.extend_from_slice(&rel.to_le_bytes());
        // The cipher text lives at RVA 0x3000, one page past the stub.
        let mut file = packed_pe(&stub, 0x1000);
        // Grow the stub section's raw data so the cipher is inside the file.
        let sec_table = 0x80 + 24 + 0xe0;
        let s1 = sec_table + 40;
        file[s1 + 8..s1 + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualSize
        file[s1 + 16..s1 + 20].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfRawData
        let stub_raw = 0x400usize;
        file.resize(stub_raw + 0x2000, 0);
        file[stub_raw + 0x1000..stub_raw + 0x1000 + cipher.len()].copy_from_slice(&cipher);
        let opt = 0x80 + 24;
        file[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage

        let r = unpack(&file, &tiny_limits());
        let u = r.unpacked.expect("the image was reconstructed");
        assert!(u.reached_oep, "stopped at the tail jump: {}", r.stop);
        assert_eq!(u.oep_rva, 0x1000);
        let pe = PeImage::parse(&u.data).unwrap();
        assert_eq!(pe.entry_rva, 0x1000, "the dump's entry point is the OEP");
        let at = pe.sections[0].raw_ptr as usize;
        assert_eq!(
            &u.data[at..at + plain.len()],
            &plain,
            "the decrypted program is in the dump"
        );
    }

    /// A PE whose image runs up against the top of the address space must not
    /// hang the scan.
    ///
    /// `ImageBase` is a header field with no upper bound, so `base +
    /// SizeOfImage` can pass 4 GiB. Any walk that steps a `u32` cursor toward a
    /// saturated end address wraps to zero and never reaches it, and this walk
    /// runs *after* the emulation loop, so the tick budget, the progress window
    /// and the page cap are all already spent. Nothing else would stop it.
    ///
    /// The watchdog is the assertion: on a hang the thread never finishes, and
    /// the test fails on the join deadline rather than taking the suite with it.
    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "spawns a thread: wasm32-wasip1 has none"
    )]
    fn an_image_at_the_top_of_the_address_space_terminates() {
        // 32 pages, so mapping stays well inside the page budget; the overflow
        // is in the arithmetic, not in how much is mapped.
        let mut file = packed_pe(&[0xc3], 0x1000); // `ret`
        let opt = 0x80 + 24;
        file[opt + 28..opt + 32].copy_from_slice(&0xFFFF_0000u32.to_le_bytes()); // ImageBase
        file[opt + 56..opt + 60].copy_from_slice(&0x0002_0000u32.to_le_bytes()); // SizeOfImage

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = unpack(&file, &EmuLimits::default());
            let _ = tx.send(r.dirty_bytes);
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(20)).is_ok(),
            "unpack did not return for an image based at 0xFFFF0000. The \
             dirty-page walk stepped a u32 cursor past a saturated end address, \
             wrapped to zero, and never terminated."
        );
    }

    #[test]
    fn a_small_rewrite_is_not_an_unpack() {
        // The same stub as above under the shipping thresholds: it rebuilds 16
        // bytes and jumps to them, which is what an obfuscated program's jump
        // table looks like, not what an unpacker's output looks like. No entry
        // point is claimed and no dump is offered.
        let plain: [u8; 16] = *b"ORIGINAL PROGRAM";
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let mut stub = vec![
            0xbe, 0x00, 0x30, 0x40, 0x00, // mov esi, 0x403000
            0xbf, 0x00, 0x10, 0x40, 0x00, // mov edi, 0x401000
            0xb9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 16
            0xac, 0x34, 0x5a, 0xaa, 0xe2, 0xfa,
        ];
        let jmp_at = 0x0040_2000u32 + stub.len() as u32;
        let rel = 0x0040_1000u32.wrapping_sub(jmp_at + 5) as i32;
        stub.push(0xe9);
        stub.extend_from_slice(&rel.to_le_bytes());
        let mut file = packed_pe(&stub, 0x1000);
        let sec_table = 0x80 + 24 + 0xe0;
        let s1 = sec_table + 40;
        file[s1 + 8..s1 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        file[s1 + 16..s1 + 20].copy_from_slice(&0x2000u32.to_le_bytes());
        file.resize(0x400 + 0x2000, 0);
        file[0x1400..0x1400 + cipher.len()].copy_from_slice(&cipher);

        let r = unpack(&file, &EmuLimits::default());
        assert!(
            r.unpacked.is_none(),
            "16 rebuilt bytes are below the floor: {}",
            r.stop
        );
    }

    #[test]
    fn a_stub_that_never_writes_produces_no_dump() {
        // ret: does nothing, writes nothing. There is no reconstruction to
        // report, and inventing one would be worse than reporting none.
        let file = packed_pe(&[0xc3], 0x1000);
        let r = unpack(&file, &EmuLimits::default());
        assert!(r.unpacked.is_none());
        assert_eq!(r.dirty_bytes, 0);
        assert!(r.stop.contains("returned to the loader"), "{}", r.stop);
    }

    #[test]
    fn an_endless_loop_is_stopped_by_the_tick_budget() {
        // eb fe = jmp $
        let file = packed_pe(&[0xeb, 0xfe], 0x1000);
        let limits = EmuLimits {
            max_ticks: 10_000,
            ..Default::default()
        };
        let r = unpack(&file, &limits);
        assert!(r.stop.contains("budget"), "{}", r.stop);
        assert!(r.ticks >= 10_000);
    }

    #[test]
    fn a_fault_is_delivered_to_the_stubs_own_seh_handler() {
        // Install a handler, fault, and have the handler rewrite the context's
        // EIP so execution continues: the anti-emulation pattern.
        //
        //   68 <handler>      push handler
        //   64 ff 35 00 00 00 00   push fs:[0]
        //   64 89 25 00 00 00 00   mov fs:[0], esp
        //   31 c0             xor eax, eax
        //   c7 00 00 00 00 00 mov dword [eax], 0     <- access violation
        //   b8 01 00 00 00    mov eax, 1             <- resumed here
        //   c3                ret
        // handler:
        //   8b 44 24 0c       mov eax, [esp+0xc]     ; CONTEXT*
        //   8b 4c 24 04       mov ecx, [esp+4]       ; unused
        //   c7 80 b8 00 00 00 <resume>  mov [eax+0xb8], resume
        //   31 c0             xor eax, eax           ; ExceptionContinueExecution
        //   c3                ret
        let base = 0x0040_2000u32;
        let mut stub: Vec<u8> = Vec::new();
        let handler_at_placeholder = stub.len() + 1;
        stub.extend_from_slice(&[0x68, 0, 0, 0, 0]); // push handler (patched)
        stub.extend_from_slice(&[0x64, 0xff, 0x35, 0, 0, 0, 0]); // push fs:[0]
        stub.extend_from_slice(&[0x64, 0x89, 0x25, 0, 0, 0, 0]); // mov fs:[0], esp
        stub.extend_from_slice(&[0x31, 0xc0]); // xor eax, eax
        stub.extend_from_slice(&[0xc7, 0x00, 0, 0, 0, 0]); // mov [eax], 0
        let resume_off = stub.len();
        stub.extend_from_slice(&[0xa3, 0x00, 0x10, 0x40, 0x00]); // mov [0x401000], eax
        stub.extend_from_slice(&[0xe9, 0, 0, 0, 0]); // jmp .text (patched)
        let jmp_at = base + stub.len() as u32 - 5;
        let rel = 0x0040_1000u32.wrapping_sub(jmp_at + 5) as i32;
        let n = stub.len();
        stub[n - 4..].copy_from_slice(&rel.to_le_bytes());

        let handler_off = stub.len();
        stub.extend_from_slice(&[0x8b, 0x44, 0x24, 0x0c]); // mov eax, [esp+0xc]
        stub.extend_from_slice(&[0xc7, 0x80, 0xb8, 0x00, 0x00, 0x00]); // mov [eax+0xb8], imm32
        stub.extend_from_slice(&(base + resume_off as u32).to_le_bytes());
        stub.extend_from_slice(&[0x31, 0xc0, 0xc3]); // xor eax, eax ; ret

        let handler_va = base + handler_off as u32;
        stub[handler_at_placeholder..handler_at_placeholder + 4]
            .copy_from_slice(&handler_va.to_le_bytes());

        let file = packed_pe(&stub, 0x1000);
        let r = unpack(&file, &tiny_limits());
        assert!(
            r.unpacked.as_ref().is_some_and(|u| u.reached_oep),
            "the handler resumed execution and the stub reached its target: {}",
            r.stop
        );
    }

    /// The handler every test below installs: `mov eax,[esp+0xc]` (the
    /// `CONTEXT`), set its Eip to `resume`, `ExceptionContinueExecution`.
    fn resume_handler(resume: u32) -> Vec<u8> {
        let mut h = vec![0x8b, 0x44, 0x24, 0x0c, 0xc7, 0x80, 0xb8, 0x00, 0x00, 0x00];
        h.extend_from_slice(&resume.to_le_bytes());
        h.extend_from_slice(&[0x31, 0xc0, 0xc3]);
        h
    }

    /// `push handler ; push fs:[0] ; mov fs:[0], esp`.
    fn install_handler(handler: u32) -> Vec<u8> {
        let mut s = vec![0x68];
        s.extend_from_slice(&handler.to_le_bytes());
        s.extend_from_slice(&[0x64, 0xff, 0x35, 0, 0, 0, 0]);
        s.extend_from_slice(&[0x64, 0x89, 0x25, 0, 0, 0, 0]);
        s
    }

    /// `mov [0x401000], eax ; jmp 0x401000`: the tail the stubs above end in,
    /// placed at `at`.
    fn store_and_jump(at: u32) -> Vec<u8> {
        let mut t = vec![0xa3, 0x00, 0x10, 0x40, 0x00, 0xe9];
        let rel = 0x0040_1000u32.wrapping_sub(at + 10) as i32;
        t.extend_from_slice(&rel.to_le_bytes());
        t
    }

    #[test]
    fn a_write_to_the_headers_is_an_access_violation() {
        // Windows maps the headers read-only. A stub that stores into them
        // gets its handler, and one that is let through goes on to the next
        // instruction, which here spins.
        //
        //   <install handler>
        //   c6 05 00 00 40 00 00   mov byte [0x400000], 0   <- access violation
        //   eb fe                  jmp $                    <- if let through
        //   <store_and_jump>                                <- the handler resumes here
        let base = 0x0040_2000u32;
        let mut stub = install_handler(0);
        stub.extend_from_slice(&[0xc6, 0x05, 0x00, 0x00, 0x40, 0x00, 0x00]);
        stub.extend_from_slice(&[0xeb, 0xfe]);
        let resume = base + stub.len() as u32;
        stub.extend_from_slice(&store_and_jump(resume));
        let handler = base + stub.len() as u32;
        stub[1..5].copy_from_slice(&handler.to_le_bytes());
        stub.extend_from_slice(&resume_handler(resume));

        let limits = EmuLimits {
            max_ticks: 50_000,
            ..tiny_limits()
        };
        let r = unpack(&packed_pe(&stub, 0x1000), &limits);
        assert!(
            r.unpacked.as_ref().is_some_and(|u| u.reached_oep),
            "the store did not fault into the handler: {}",
            r.stop
        );
    }

    #[test]
    fn a_handler_finds_its_frame_one_link_down_the_chain() {
        // ntdll runs a handler under a registration record of its own, linked
        // in front of the chain, so `[[fs:0]]` is the frame the handler was
        // called for (Petite's handler unwinds to its frame this way). This
        // handler checks that against the EstablisherFrame argument.
        //
        //   xor eax,eax ; mov [eax], 0          <- access violation
        // handler:
        //   64 a1 00 00 00 00   mov eax, fs:[0]
        //   8b 00               mov eax, [eax]
        //   3b 44 24 08         cmp eax, [esp+8]
        //   75 11               jne bad
        //   <resume_handler>
        // bad:
        //   eb fe               jmp $
        let base = 0x0040_2000u32;
        let mut stub = install_handler(0);
        stub.extend_from_slice(&[0x31, 0xc0, 0xc7, 0x00, 0, 0, 0, 0]);
        let resume = base + stub.len() as u32;
        stub.extend_from_slice(&store_and_jump(resume));
        let handler = base + stub.len() as u32;
        stub[1..5].copy_from_slice(&handler.to_le_bytes());
        stub.extend_from_slice(&[0x64, 0xa1, 0, 0, 0, 0, 0x8b, 0x00, 0x3b, 0x44, 0x24, 0x08]);
        stub.extend_from_slice(&[0x75, 0x11]);
        stub.extend_from_slice(&resume_handler(resume));
        stub.extend_from_slice(&[0xeb, 0xfe]);

        let limits = EmuLimits {
            max_ticks: 50_000,
            ..tiny_limits()
        };
        let r = unpack(&packed_pe(&stub, 0x1000), &limits);
        assert!(
            r.unpacked.as_ref().is_some_and(|u| u.reached_oep),
            "the handler did not find its frame at [[fs:0]]: {}",
            r.stop
        );
    }

    /// A packed PE whose `.text` is two pages (0x1000 and 0x2000) and whose
    /// stub, at 0x3000, carries `payload` at +0x800. The image is 0x4000, so
    /// two dirty pages are half of it.
    fn two_page_text(stub: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut file = packed_pe(stub, 0x1000);
        let sec_table = 0x80 + 24 + 0xe0;
        let (s0, s1) = (sec_table, sec_table + 40);
        let opt = 0x80 + 24;
        file[s0 + 8..s0 + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualSize
        file[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        file[s1 + 12..s1 + 16].copy_from_slice(&0x3000u32.to_le_bytes());
        file[s1 + 16..s1 + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // SizeOfRawData
        file[opt + 16..opt + 20].copy_from_slice(&0x3000u32.to_le_bytes()); // entry
        file[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
        file.resize(0x400 + 0x1000, 0);
        file[0x400 + 0x800..0x400 + 0x800 + payload.len()].copy_from_slice(payload);
        file
    }

    /// `mov esi, 0x403800 ; mov edi, 0x401fe0 ; mov ecx, 0x40 ; rep movsb`:
    /// copy the payload across the page boundary inside `.text`.
    fn copy_across_the_pages() -> Vec<u8> {
        vec![
            0xbe, 0x00, 0x38, 0x40, 0x00, 0xbf, 0xe0, 0x1f, 0x40, 0x00, 0xb9, 0x40, 0x00, 0x00,
            0x00, 0xf3, 0xa4,
        ]
    }

    #[test]
    fn a_handler_the_stub_unpacked_is_not_the_entry_point() {
        // The stub unpacks its handler along with the program and the
        // exception delivers control there: a rebuilt page in another section,
        // entered without a jump. The handler hands control back to the stub,
        // which jumps into the program on the next page.
        //
        //   <install handler 0x401fe0> ; <copy_across_the_pages>
        //   cc          int3
        //   eb fe       jmp $
        // resume:
        //   e9 <0x402000>
        // payload: the handler at 0x401fe0 resuming at `resume`, and at
        // 0x402000 a `ret`.
        let mut stub = install_handler(0x0040_1fe0);
        stub.extend_from_slice(&copy_across_the_pages());
        stub.extend_from_slice(&[0xcc, 0xeb, 0xfe]);
        let resume = 0x0040_3000 + stub.len() as u32;
        stub.push(0xe9);
        stub.extend_from_slice(&0x0040_2000u32.wrapping_sub(resume + 5).to_le_bytes());
        let mut payload = resume_handler(resume);
        payload.resize(0x20, 0x90);
        payload.push(0xc3);

        let r = unpack(&two_page_text(&stub, &payload), &tiny_limits());
        let u = r.unpacked.expect("the image was reconstructed");
        assert!(u.reached_oep, "{}", r.stop);
        assert_eq!(
            u.oep_rva, 0x2000,
            "the handler was taken for the entry point"
        );
    }

    #[test]
    fn an_entry_point_that_only_jumps_out_of_its_section_is_not_the_stub() {
        // NsPack's entry is a `jmp` in the first section, whose code is the
        // program; the stub is elsewhere and jumps back into the first section.
        //
        // .text (entry 0x1000): e9 <rel to 0x402000>
        // stub  (0x402000):     copy 16 bytes to 0x401100 ; jmp 0x401100
        let plain: [u8; 16] = *b"ORIGINAL PROGRAM";
        let mut stub = vec![0xbe, 0x00, 0x30, 0x40, 0x00, 0xbf, 0x00, 0x11, 0x40, 0x00];
        stub.extend_from_slice(&[0xb9, 0x10, 0x00, 0x00, 0x00, 0xf3, 0xa4]);
        let jmp_at = 0x0040_2000u32 + stub.len() as u32;
        stub.push(0xe9);
        stub.extend_from_slice(&0x0040_1100u32.wrapping_sub(jmp_at + 5).to_le_bytes());

        let mut file = packed_pe(&stub, 0x1000);
        let sec_table = 0x80 + 24 + 0xe0;
        let opt = 0x80 + 24;
        // The stub section carries the plain bytes at +0x1000.
        file[sec_table + 40 + 8..sec_table + 40 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        file[sec_table + 40 + 16..sec_table + 40 + 20].copy_from_slice(&0x2000u32.to_le_bytes());
        file[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
        file.resize(0x400 + 0x2000, 0);
        file[0x400 + 0x1000..0x400 + 0x1010].copy_from_slice(&plain);
        // .text gets 0x200 bytes of raw data holding the trampoline.
        let raw = file.len();
        file.resize(raw + 0x200, 0);
        let rel = 0x0040_2000u32.wrapping_sub(0x0040_1000 + 5);
        file[raw] = 0xe9;
        file[raw + 1..raw + 5].copy_from_slice(&rel.to_le_bytes());
        file[sec_table + 16..sec_table + 20].copy_from_slice(&0x200u32.to_le_bytes());
        file[sec_table + 20..sec_table + 24].copy_from_slice(&(raw as u32).to_le_bytes());
        file[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry

        let r = unpack(&file, &tiny_limits());
        let u = r.unpacked.expect("the image was reconstructed");
        assert!(u.reached_oep, "{}", r.stop);
        assert_eq!(u.oep_rva, 0x1100);
    }

    #[test]
    fn a_program_smaller_than_the_floor_is_still_recognised() {
        // The shipping floor is 32 KiB of rewritten image, which a program of
        // 16 KiB cannot reach; for it, half the image is what counts. Two
        // pages rewritten of four, then a jump into them.
        let mut stub = copy_across_the_pages();
        stub.push(0xe9);
        let rel = 0x0040_2000u32.wrapping_sub(0x0040_3000 + stub.len() as u32 + 4);
        stub.extend_from_slice(&rel.to_le_bytes());
        let mut payload = vec![0x90; 0x20];
        payload.push(0xc3);

        let r = unpack(&two_page_text(&stub, &payload), &EmuLimits::default());
        let u = r.unpacked.expect("the image was reconstructed");
        assert!(u.reached_oep, "{}", r.stop);
        assert_eq!(u.oep_rva, 0x2000);
    }

    #[test]
    fn a_rep_that_faults_part_way_is_charged_for_what_it_did() {
        // `rep stosb` of 0x1000 bytes from 0x100 bytes before the end of the
        // image faults on the next page; a handler resumes past it. The
        // stores before the fault used to cost one tick in all, so a stub
        // looping through this had a budget that never ran out.
        //
        //   68 <handler>, 64 ff 35 .., 64 89 25 ..   install the handler
        //   31 c0                 xor eax, eax
        //   bf 00 2f 40 00        mov edi, 0x402f00
        //   b9 00 10 00 00        mov ecx, 0x1000
        //   f3 aa                 rep stosb          <- faults after 0x100 stores
        //   a3 00 10 40 00        mov [0x401000], eax   <- resumed here
        //   e9 ..                 jmp .text
        let base = 0x0040_2000u32;
        let mut stub: Vec<u8> = Vec::new();
        let handler_at_placeholder = stub.len() + 1;
        stub.extend_from_slice(&[0x68, 0, 0, 0, 0]);
        stub.extend_from_slice(&[0x64, 0xff, 0x35, 0, 0, 0, 0]);
        stub.extend_from_slice(&[0x64, 0x89, 0x25, 0, 0, 0, 0]);
        stub.extend_from_slice(&[0x31, 0xc0]);
        stub.extend_from_slice(&[0xbf, 0x00, 0x2f, 0x40, 0x00]);
        stub.extend_from_slice(&[0xb9, 0x00, 0x10, 0x00, 0x00]);
        stub.extend_from_slice(&[0xf3, 0xaa]);
        let resume_off = stub.len();
        stub.extend_from_slice(&[0xa3, 0x00, 0x10, 0x40, 0x00]);
        stub.extend_from_slice(&[0xe9, 0, 0, 0, 0]);
        let jmp_at = base + stub.len() as u32 - 5;
        let rel = 0x0040_1000u32.wrapping_sub(jmp_at + 5) as i32;
        let n = stub.len();
        stub[n - 4..].copy_from_slice(&rel.to_le_bytes());

        let handler_off = stub.len();
        stub.extend_from_slice(&[0x8b, 0x44, 0x24, 0x0c]); // mov eax, [esp+0xc]
        stub.extend_from_slice(&[0xc7, 0x80, 0xb8, 0x00, 0x00, 0x00]); // mov [eax+0xb8], imm32
        stub.extend_from_slice(&(base + resume_off as u32).to_le_bytes());
        stub.extend_from_slice(&[0x31, 0xc0, 0xc3]);

        let handler_va = base + handler_off as u32;
        stub[handler_at_placeholder..handler_at_placeholder + 4]
            .copy_from_slice(&handler_va.to_le_bytes());

        let file = packed_pe(&stub, 0x1000);
        let r = unpack(&file, &tiny_limits());
        assert!(r.ticks >= 0x100, "ticks {}: {}", r.ticks, r.stop);
    }

    #[test]
    fn an_unimplemented_instruction_is_reported_not_swallowed() {
        // 0f 51 c0 = sqrtps, which the interpreter does not implement.
        let file = packed_pe(&[0x0f, 0x51, 0xc0], 0x1000);
        let r = unpack(&file, &EmuLimits::default());
        assert!(r.stop.contains("Sqrtps"), "{}", r.stop);
        assert!(
            r.unpacked.is_none(),
            "nothing was written, so nothing is claimed"
        );
    }

    #[test]
    fn a_stub_that_walks_the_peb_finds_kernel32_and_calls_it() {
        //   64 a1 30 00 00 00   mov eax, fs:[0x30]     ; PEB
        //   8b 40 0c            mov eax, [eax+0xc]     ; Ldr
        //   8b 40 1c            mov eax, [eax+0x1c]    ; InInitializationOrder
        //   8b 00               mov eax, [eax]         ; second entry (kernel32)
        //   8b 58 08            mov ebx, [eax+8]       ; DllBase
        //   89 1d 00 10 40 00   mov [0x401000], ebx    ; prove it, in .text
        //   c3                  ret
        let stub = vec![
            0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0x8b, 0x40, 0x0c, 0x8b, 0x40, 0x1c, 0x8b, 0x00,
            0x8b, 0x58, 0x08, 0x89, 0x1d, 0x00, 0x10, 0x40, 0x00, 0xc3,
        ];
        let file = packed_pe(&stub, 0x1000);
        let r = unpack(&file, &tiny_limits());
        let u = r.unpacked.expect("the stub wrote into the image");
        let pe = PeImage::parse(&u.data).unwrap();
        let at = pe.sections[0].raw_ptr as usize;
        let found = u32::from_le_bytes(u.data[at..at + 4].try_into().unwrap());
        assert_eq!(
            found, 0x7c80_0000,
            "the walk reached the synthetic kernel32"
        );
    }

    /// A payload as a stub leaves it in memory it allocated: the headers of a
    /// PE whose section table gives file offsets, and each section's bytes at
    /// its address.
    fn payload_in_memory(mem: &mut Mem, base: u32) {
        let file = packed_pe(&[0xc3], 0x1000);
        mem.map(base, 0x3000).unwrap();
        mem.write_bytes(base, &file[..0x400]).unwrap();
        mem.write_bytes(base + 0x1000, b"PAYLOAD AT ITS RVA")
            .unwrap();
        mem.write_bytes(base + 0x2000, &[0xc3]).unwrap();
    }

    #[test]
    fn an_allocated_payload_has_its_raw_pointers_at_its_addresses() {
        let mut mem = Mem::new(4096);
        let own = packed_pe(&[0xc3], 0x1000);
        let mut env = Env::new(&mut mem, 0x0040_0000, 0x3000, &own).unwrap();
        let base = 0x0100_0000;
        payload_in_memory(&mut mem, base);
        env.allocations.push((base, 0x3000));
        // One larger than the cap is said to be left out.
        let limits = |max_dump| EmuLimits {
            max_dump,
            ..Default::default()
        };
        let p = allocated_payloads(&env, &mut mem, &limits(0x2fff), &[]);
        assert_eq!((p.images.len(), p.too_large), (0, true));
        let p = allocated_payloads(&env, &mut mem, &limits(1 << 20), &[]);
        assert_eq!((p.images.len(), p.too_large), (1, false));
        let found = p.images;
        let pe = PeImage::parse(&found[0]).unwrap();
        for s in &pe.sections {
            assert_eq!(s.raw_ptr, s.vaddr, "a raw pointer is the address");
        }
        let at = pe.sections[0].raw_ptr as usize;
        assert_eq!(&found[0][at..at + 18], b"PAYLOAD AT ITS RVA");
        assert_eq!(pe.entry_rva, 0x2000, "the payload keeps its entry point");
    }

    #[test]
    fn a_copy_of_the_stubs_own_file_is_not_a_payload() {
        let mut mem = Mem::new(4096);
        let own = packed_pe(&[0xc3], 0x1000);
        let mut env = Env::new(&mut mem, 0x0040_0000, 0x3000, &own).unwrap();
        let base = 0x0100_0000;
        mem.map(base, 0x3000).unwrap();
        mem.write_bytes(base, &own[..0x1000]).unwrap();
        env.allocations.push((base, 0x3000));
        assert!(
            allocated_payloads(&env, &mut mem, &EmuLimits::default(), &own)
                .images
                .is_empty()
        );
    }

    #[test]
    fn every_image_in_allocated_memory_is_listed_once_within_the_caps() {
        let mut mem = Mem::new(4096);
        let own = packed_pe(&[0xc3], 0x1000);
        let mut env = Env::new(&mut mem, 0x0040_0000, 0x3000, &own).unwrap();
        // Six different images, then the first one again.
        for i in 0..7u32 {
            let base = 0x0100_0000 + i * 0x1_0000;
            payload_in_memory(&mut mem, base);
            mem.write_bytes(base + 0x1100, &[(i % 6) as u8 + 1])
                .unwrap();
            env.allocations.push((base, 0x3000));
        }
        let run = |env: &Env, mem: &mut Mem, max_ticks, max_payload_bytes| {
            let limits = EmuLimits {
                max_ticks,
                max_payload_bytes,
                ..Default::default()
            };
            let p = allocated_payloads(env, mem, &limits, &[]);
            (p.images.len(), p.cut)
        };
        assert_eq!(run(&env, &mut mem, u64::MAX, u64::MAX), (6, false));
        assert_eq!(run(&env, &mut mem, u64::MAX, 2 * 0x3000), (2, true));
        // Copying one image is 193 ticks.
        assert_eq!(run(&env, &mut mem, 3 * 193, u64::MAX), (3, true));
    }

    /// Run `code`, then the tail that jumps into the program, with a handler
    /// installed: whether it got there. `handler` is given its own address; the
    /// tail starts 12 bytes before it.
    fn reaches_the_program(code: &[u8], handler: impl Fn(u32) -> Vec<u8>) -> Result<(), String> {
        let base = 0x0040_2000u32;
        let mut stub = install_handler(0);
        stub.extend_from_slice(code);
        let tail = base + stub.len() as u32;
        stub.extend_from_slice(&store_and_jump(tail));
        stub.extend_from_slice(&[0xeb, 0xfe]);
        let at = base + stub.len() as u32;
        stub[1..5].copy_from_slice(&at.to_le_bytes());
        stub.extend_from_slice(&handler(at));
        let limits = EmuLimits {
            max_ticks: 50_000,
            ..tiny_limits()
        };
        let r = unpack(&packed_pe(&stub, 0x1000), &limits);
        match r.unpacked {
            Some(u) if u.reached_oep => Ok(()),
            _ => Err(r.stop),
        }
    }

    /// A single step is reported at the instruction that comes next, so a
    /// handler that only returns does not run the one before again.
    #[test]
    fn a_single_step_resumes_at_the_next_instruction() {
        let code = [
            0x31, 0xdb, // xor ebx, ebx
            0x9c, 0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9d, // TF on
            0x43, // inc ebx
            0x83, 0xfb, 0x01, // cmp ebx, 1
            0x75, 0x0a, // jne past the tail, to jmp $
        ];
        // and dword [context.EFlags], ~TF ; ExceptionContinueExecution
        let handler = [
            0x8b, 0x44, 0x24, 0x0c, 0x81, 0xa0, 0xc0, 0, 0, 0, 0xff, 0xfe, 0xff, 0xff, 0x31, 0xc0,
            0xc3,
        ];
        assert_eq!(
            reaches_the_program(&code, |_| handler.to_vec()),
            Ok(()),
            "the stepped instruction ran twice"
        );
    }

    /// A handler arms a breakpoint through the debug registers of its
    /// `CONTEXT`; the breakpoint is taken, and resuming with RF runs the
    /// instruction.
    #[test]
    fn a_breakpoint_set_in_the_context_is_taken_once() {
        let code = [
            0x31, 0xdb, // xor ebx, ebx
            0xcc, // int3
            0x90, // nop, at 0x402016
            0x83, 0xfb, 0x01, // cmp ebx, 1
            0x75, 0x0a, // jne past the tail, to jmp $
        ];
        let mut handler = vec![
            0x8b, 0x44, 0x24, 0x04, // mov eax, [esp+4]
            0x8b, 0x4c, 0x24, 0x0c, // mov ecx, [esp+0xc]
            0x81, 0x38, 0x03, 0x00, 0x00, 0x80, // cmp dword [eax], breakpoint
            0x75, 0x17, // jne step
            0xc7, 0x41, 0x04, 0x16, 0x20, 0x40, 0x00, // Dr0 = 0x402016
            0xc7, 0x41, 0x18, 0x01, 0x00, 0x00, 0x00, // Dr7 = L0
            0xff, 0x81, 0xb8, 0, 0, 0, // inc Eip, past the int3
            0x31, 0xc0, 0xc3,
        ];
        handler.extend_from_slice(&[
            0xff, 0x81, 0xa4, 0, 0, 0, // step: inc Ebx
            0x81, 0x89, 0xc0, 0, 0, 0, 0, 0, 0x01, 0, // EFlags |= RF
            0x31, 0xc0, 0xc3,
        ]);
        assert_eq!(reaches_the_program(&code, |_| handler.clone()), Ok(()));
    }

    /// An access violation carries what was done to which address, and one
    /// raised inside a handler returns to it, which then resumes the first.
    #[test]
    fn a_handler_that_faults_is_resumed_and_resumes() {
        let code = [0xc7, 0x05, 0x10, 0, 0, 0, 0, 0, 0, 0]; // mov dword [0x10], 0
        let handler = |at: u32| {
            let mut h = vec![
                0x8b, 0x44, 0x24, 0x04, // mov eax, [esp+4]: the record
                0x83, 0x78, 0x10, 0x02, 0x75, 0x33, // two parameters, or spin
                0x83, 0x78, 0x14, 0x01, 0x75, 0x2d, // a write, or spin
                0x83, 0x78, 0x18, 0x10, 0x74, 0x11, // at 0x10: the first fault
            ];
            h.extend_from_slice(&resume_handler(at + 44));
            h.extend_from_slice(&[0xa3, 0x20, 0, 0, 0]); // mov [0x20], eax
            h.extend_from_slice(&resume_handler(at - 12));
            h.extend_from_slice(&[0xeb, 0xfe]);
            h
        };
        assert_eq!(reaches_the_program(&code, handler), Ok(()));
    }

    /// A push below the committed stack commits a page and is then done.
    #[test]
    fn a_push_that_grows_the_stack_is_not_lost() {
        let code = [
            0xbc, 0x00, 0x00, 0x10, 0x00, // mov esp, STACK_BASE
            0x68, 0x78, 0x56, 0x34, 0x12, // push 0x12345678
            0x58, // pop eax
            0x81, 0xfc, 0x00, 0x00, 0x10, 0x00, // cmp esp, STACK_BASE
            0x75, 0x11, // jne past the tail, to jmp $
            0x3d, 0x78, 0x56, 0x34, 0x12, // cmp eax, 0x12345678
            0x75, 0x0a, // jne past the tail, to jmp $
        ];
        assert_eq!(reaches_the_program(&code, |_| vec![0xcc]), Ok(()));
    }

    /// An exception nothing handles ends a TLS callback, not the run.
    #[test]
    fn a_tls_callback_that_faults_leaves_the_entry_point_to_run() {
        let mut stub = store_and_jump(0x0040_2000);
        stub.resize(0x300, 0);
        stub[0x100..0x105].copy_from_slice(&[0xa3, 0, 0, 0, 0]); // mov [0], eax
        for (at, v) in [
            (0x208, 0x0040_2230u32), // AddressOfIndex
            (0x20c, 0x0040_2240),    // AddressOfCallBacks
            (0x240, 0x0040_2100),
        ] {
            stub[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        let mut file = packed_pe(&stub, 0x1000);
        let opt = 0x80 + 24;
        file[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        file[opt + 168..opt + 172].copy_from_slice(&0x2200u32.to_le_bytes());
        file[opt + 172..opt + 176].copy_from_slice(&0x18u32.to_le_bytes());
        let r = unpack(&file, &tiny_limits());
        assert!(r.unpacked.is_some_and(|u| u.reached_oep), "{}", r.stop);
    }

    /// An image that was rebuilt and is too large to write out is reported.
    #[test]
    fn a_dump_over_its_cap_is_said_to_be_left_out() {
        let mut stub = copy_across_the_pages();
        stub.push(0xe9);
        let rel = 0x0040_2000u32.wrapping_sub(0x0040_3000 + stub.len() as u32 + 4);
        stub.extend_from_slice(&rel.to_le_bytes());
        let file = two_page_text(&stub, &[0x90; 0x40]);
        for (max_dump, left_out) in [(0x4000, false), (0x3fff, true)] {
            let r = unpack(
                &file,
                &EmuLimits {
                    max_dump,
                    ..tiny_limits()
                },
            );
            assert_eq!(r.unpacked.is_none(), left_out, "{}", r.stop);
            assert_eq!(r.out_of_pages, left_out, "{}", r.stop);
        }
    }

    /// Binding the imports, done before the first instruction, is counted.
    #[test]
    fn the_work_of_binding_imports_is_in_the_ticks() {
        let mut stub = vec![0xc3];
        stub.resize(0x300, 0);
        let mut put = |at: usize, b: &[u8]| stub[at..at + b.len()].copy_from_slice(b);
        put(0x20c, &0x2240u32.to_le_bytes());
        put(0x210, &0x2260u32.to_le_bytes());
        put(0x240, b"kernel32.dll\0");
        put(0x260, &0x2280u32.to_le_bytes());
        put(0x282, b"GetProcAddress\0");
        let mut file = packed_pe(&stub, 0x1000);
        let plain = unpack(&file, &tiny_limits()).ticks;
        let opt = 0x80 + 24;
        file[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        file[opt + 104..opt + 108].copy_from_slice(&0x2200u32.to_le_bytes());
        file[opt + 108..opt + 112].copy_from_slice(&40u32.to_le_bytes());
        let ticks = unpack(&file, &tiny_limits()).ticks;
        assert!(ticks >= plain + 6, "{plain} without imports, {ticks} with");
    }
}
