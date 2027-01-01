//! Emulation-based unpacking of PE runtime packers, through the public API.
//!
//! A runtime packer's format is whatever its author chose; what every one of
//! them has in common is that the stub must rebuild the original image in
//! memory and jump to it. exav runs the stub in a sandboxed x86 interpreter and
//! captures that moment, which is why it does not need a decoder per packer,
//! and why a packer nobody has written a decoder for still gets unpacked.
//!
//! These tests drive the public `extract(Format::PePacked, …)` entry point with
//! hand-assembled stubs, so what is covered is the contract a caller sees: a
//! recovered image, a bounded run, and nothing invented when there is nothing
//! to recover.

use exav_unpack::{Budget, Format, Limits, extract, is_pepack, walk};

const IMAGE_BASE: u32 = 0x0040_0000;
const DEST_RVA: u32 = 0x1000;
const DEST_VSIZE: u32 = 0xd000;
const STUB_RVA: u32 = 0xe000;
/// Where the payload sits inside the stub section.
const PAYLOAD_OFF: usize = 0x1000;

/// Build a PE with the shape a packed file has: a destination section that
/// exists only in memory, and a writable section holding the stub, the packed
/// payload and the entry point.
fn packed_pe(stub: &[u8], payload: &[u8]) -> Vec<u8> {
    let pe_off = 0x80usize;
    let opt_size = 0xe0usize;
    let sec_table = pe_off + 24 + opt_size;
    let stub_raw = 0x400usize;
    let sec1_len = PAYLOAD_OFF + payload.len();
    let mut d = vec![0u8; stub_raw + sec1_len];
    d[..2].copy_from_slice(b"MZ");
    d[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    d[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes()); // i386
    d[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = coff + 20;
    d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
    d[opt + 16..opt + 20].copy_from_slice(&STUB_RVA.to_le_bytes()); // entry
    d[opt + 28..opt + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    d[opt + 56..opt + 60].copy_from_slice(&0x2_0000u32.to_le_bytes()); // SizeOfImage
    d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders

    let s0 = sec_table;
    d[s0..s0 + 5].copy_from_slice(b".text");
    d[s0 + 8..s0 + 12].copy_from_slice(&DEST_VSIZE.to_le_bytes());
    d[s0 + 12..s0 + 16].copy_from_slice(&DEST_RVA.to_le_bytes());
    d[s0 + 36..s0 + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());

    let s1 = sec_table + 40;
    d[s1..s1 + 5].copy_from_slice(b".data");
    d[s1 + 8..s1 + 12].copy_from_slice(&(sec1_len as u32).to_le_bytes());
    d[s1 + 12..s1 + 16].copy_from_slice(&STUB_RVA.to_le_bytes());
    d[s1 + 16..s1 + 20].copy_from_slice(&(sec1_len as u32).to_le_bytes());
    d[s1 + 20..s1 + 24].copy_from_slice(&(stub_raw as u32).to_le_bytes());
    d[s1 + 36..s1 + 40].copy_from_slice(&0xe000_0060u32.to_le_bytes()); // rwx

    d[stub_raw..stub_raw + stub.len()].copy_from_slice(stub);
    d[stub_raw + PAYLOAD_OFF..stub_raw + PAYLOAD_OFF + payload.len()].copy_from_slice(payload);
    d
}

/// The archetypal stub: copy `len` bytes from the payload to the destination,
/// transforming each one, then jump to what it wrote.
///
/// ```text
///   mov esi, payload ; mov edi, dest ; mov ecx, len
///   lodsb ; xor al, key ; stosb ; loop -6
///   jmp dest
/// ```
fn decrypt_stub(len: u32, key: u8) -> Vec<u8> {
    let payload_va = IMAGE_BASE + STUB_RVA + PAYLOAD_OFF as u32;
    let dest_va = IMAGE_BASE + DEST_RVA;
    let mut stub: Vec<u8> = vec![0xbe];
    stub.extend_from_slice(&payload_va.to_le_bytes());
    stub.push(0xbf);
    stub.extend_from_slice(&dest_va.to_le_bytes());
    stub.push(0xb9);
    stub.extend_from_slice(&len.to_le_bytes());
    stub.extend_from_slice(&[0xac, 0x34, key, 0xaa, 0xe2, 0xfa]);
    let jmp_at = IMAGE_BASE + STUB_RVA + stub.len() as u32;
    let rel = dest_va.wrapping_sub(jmp_at + 5) as i32;
    stub.push(0xe9);
    stub.extend_from_slice(&rel.to_le_bytes());
    stub
}

fn payload_of(marker: &[u8], len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len + marker.len());
    while v.len() < len {
        v.extend_from_slice(marker);
    }
    v
}

fn unpack(file: &[u8]) -> Vec<exav_unpack::Entry> {
    let mut limits = Limits::default();
    limits.max_extracted_bytes = 1 << 30;
    limits.max_buffer_bytes = 1 << 30;
    let mut b = Budget::new(limits);
    extract(Format::PePacked, &file, &mut b).expect("extraction stays within budget")
}

#[test]
fn a_packed_image_is_recovered_by_running_its_stub() {
    const MARKER: &[u8] = b"EXAV_PE_EMULATION_PAYLOAD";
    let plain = payload_of(MARKER, 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
    let file = packed_pe(&decrypt_stub(cipher.len() as u32, 0x5a), &cipher);

    assert!(
        is_pepack(&file),
        "the shape of a packed image must route it to the unpacker even though \
         no packer signature matches it"
    );
    let entries = unpack(&file);
    assert_eq!(entries.len(), 1, "one recovered image");
    assert_eq!(
        entries[0].name, "runtime-emulated",
        "an unpack that reached the original entry point says so in the name"
    );
    assert!(
        entries[0].data.windows(MARKER.len()).any(|w| w == MARKER),
        "the recovered image carries the decrypted payload"
    );
    assert!(
        !file.windows(MARKER.len()).any(|w| w == MARKER),
        "which is present nowhere in the packed file: only running it finds it"
    );
}

/// A packed PE far past `--max-object-bytes` has its stub run on its image,
/// which is held: what it recovers is what it recovers held in memory. An image
/// that is over the limit is not held, and that is the limit.
#[test]
fn a_packed_pe_past_the_object_limit_is_run_on_its_image() {
    use exav_unpack::source::BlockCache;
    use std::io::Cursor;
    const MARKER: &[u8] = b"EXAV_PE_PAST_THE_OBJECT_LIMIT";
    let plain = payload_of(MARKER, 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
    let mut file = packed_pe(&decrypt_stub(cipher.len() as u32, 0x5a), &cipher);
    let image = file.len();
    file.resize(image + (20 << 20), 0x90);
    let read = |limit: u64| {
        let mut limits = Limits::default();
        limits.max_buffer_bytes = limit;
        let cache = BlockCache::with_sizes(Cursor::new(file.clone()), 4096, 16 * 4096).unwrap();
        extract(Format::PePacked, &cache, &mut Budget::new(limits))
    };
    // The emulator's memory is a quarter of the limit, and takes a few MiB:
    // room for that, and less than the object.
    let entries = read(16 << 20).expect("the stub is run on the image");
    assert_eq!(entries[0].name, "runtime-emulated");
    assert!(entries[0].data.windows(MARKER.len()).any(|w| w == MARKER));
    // An image that is held but leaves the emulated process no room is the
    // memory limit.
    #[cfg(feature = "pe-emu")]
    {
        let Err(hit) = read(8 << 20) else {
            panic!("a stub with no room to run is not a clean scan");
        };
        assert!(!hit.is_corrupt(), "{hit:?}");
        assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
    }
    let Err(hit) = read(image as u64 - 1) else {
        panic!("an image over the limit is not held");
    };
    assert!(!hit.is_corrupt(), "{hit:?}");
    assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
}

/// The archive after a packed image is read from where it lies, as a
/// self-extractor's is, and not copied whole first: one longer than
/// `--max-object-bytes` is read to its end.
#[cfg(all(feature = "pe-emu", feature = "sfx"))]
#[test]
fn the_archive_after_a_packed_image_is_read_where_it_lies() {
    use exav_unpack::source::BlockCache;
    use exav_unpack::{Member, MemberMeta};
    use std::io::Cursor;
    const MARKER: &[u8] = b"EXAV_PACKED_ARCHIVE_PAST_THE_LIMIT";
    // A quarter of it is the emulator's memory, which the stub needs.
    const LIMIT: u64 = 16 << 20;
    let plain = payload_of(b"EXAV_PE_ARCHIVE_STUB", 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
    let mut file = packed_pe(&decrypt_stub(cipher.len() as u32, 0x5a), &cipher);
    // A stored entry `a` of the length of what follows its header.
    let body = LIMIT as usize + (1 << 20) + MARKER.len() - 31;
    let mut archive = b"PK\x03\x04\x14\0\0\0\0\0\0\x60\xcf\x58\0\0\0\0".to_vec();
    archive.extend_from_slice(&(body as u32).to_le_bytes());
    archive.extend_from_slice(&(body as u32).to_le_bytes());
    archive.extend_from_slice(&[1, 0, 0, 0, b'a']);
    archive.resize(LIMIT as usize + (1 << 20), 0x90);
    archive.extend_from_slice(MARKER);
    file.extend_from_slice(&archive);

    let mut limits = Limits::default();
    limits.max_buffer_bytes = LIMIT;
    let cache = BlockCache::with_sizes(Cursor::new(file), 4096, 16 * 4096).unwrap();
    let mut seen = Vec::new();
    let mut visit = |meta: &MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
        let mut tail = Vec::new();
        if let Some(Member::Stream(r)) = m {
            let mut data = Vec::new();
            r.read_to_end(&mut data).unwrap();
            tail = data[data.len().saturating_sub(MARKER.len())..].to_vec();
            seen.push((meta.name.clone(), data.len(), tail.clone()));
        } else {
            seen.push((meta.name.clone(), 0, tail));
        }
        None::<()>
    };
    walk(
        Format::PePacked,
        &cache,
        &mut Budget::new(limits),
        &mut visit,
    )
    .expect("the archive is read, not skipped for its size");
    let names: Vec<_> = seen.iter().map(|(n, ..)| n.as_str()).collect();
    assert_eq!(names, ["runtime-emulated", "sfx-payload"]);
    assert_eq!(seen[1].1, archive.len());
    assert_eq!(seen[1].2, MARKER);
}

#[test]
fn the_recovered_image_is_a_pe_the_scanner_can_walk() {
    // The dump has to be a valid PE, not a memory blob: the scanner parses it
    // again to find resources, overlays and nested content.
    const MARKER: &[u8] = b"EXAV_DUMP_IS_A_PE";
    let plain = payload_of(MARKER, 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x33).collect();
    let file = packed_pe(&decrypt_stub(cipher.len() as u32, 0x33), &cipher);
    let entries = unpack(&file);
    let dump = &entries[0].data;

    assert_eq!(&dump[..2], b"MZ");
    let e_lfanew = u32::from_le_bytes(dump[0x3c..0x40].try_into().unwrap()) as usize;
    assert_eq!(&dump[e_lfanew..e_lfanew + 4], b"PE\0\0");
    let opt = e_lfanew + 24;
    let entry = u32::from_le_bytes(dump[opt + 16..opt + 20].try_into().unwrap());
    assert_eq!(
        entry, DEST_RVA,
        "the dump's entry point is where the stub transferred control, not the \
         packer's"
    );
}

/// The emulator's work is bounded per top-level file, not only per stub: an
/// archive of many packed executables must not multiply it without limit.
#[test]
fn emulation_is_bounded_across_the_whole_scan() {
    let steps = |n: u64| {
        let mut l = Limits::default();
        l.max_pe_emulation_steps = n;
        Budget::new(l)
    };
    let looping = packed_pe(&[0xeb, 0xfe], b"payload");
    let mut b = steps(10_000);
    match extract(Format::PePacked, &looping, &mut b) {
        Err(hit) => assert!(!hit.is_corrupt(), "a budget stop, not a decode failure"),
        Ok(entries) => panic!("the scan-wide emulation budget did not stop the run: {entries:?}"),
    }

    // Shared, not per stub: a stub that fits alone does not get a fresh budget
    // after another one spent it. The stub runs four instructions per byte.
    let plain = payload_of(b"EXAV_SHARED_EMULATION_BUDGET", 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
    let small = packed_pe(&decrypt_stub(cipher.len() as u32, 0x5a), &cipher);
    let mut b = steps(300_000);
    assert!(
        extract(Format::PePacked, &small, &mut b).is_ok(),
        "fits once"
    );
    assert!(
        extract(Format::PePacked, &small, &mut b).is_err(),
        "not twice"
    );
}

#[test]
fn a_stub_that_loops_forever_is_bounded_and_yields_nothing() {
    // `jmp $`: the file never unpacks. The run must end on its own budget and
    // report nothing rather than hanging or inventing an image, and the
    // limit that ended it is named.
    let file = packed_pe(&[0xeb, 0xfe], b"payload");
    let started = std::time::Instant::now();
    let (names, end) = walked(&file, Limits::default());
    assert!(names.is_empty(), "nothing was rebuilt: {names:?}");
    let hit = end.expect_err("a stub that never wrote its image is not a clean scan");
    assert!(hit.reason.contains("--max-pe-idle-steps"), "{}", hit.reason);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(120),
        "the instruction budget bounds the run"
    );
}

#[test]
fn an_ordinary_program_is_not_routed_to_the_emulator() {
    // A normal PE (entry point at the start of a read-only code section) is
    // not emulated at all. The cost of the emulator has to fall on files that
    // look packed, not on every executable that gets scanned.
    let mut file = packed_pe(&decrypt_stub(0x100, 0x5a), b"payload");
    let sec_table = 0x80 + 24 + 0xe0;
    // Entry point into section 0, and make both sections read-only code.
    let opt = 0x80 + 24;
    file[opt + 16..opt + 20].copy_from_slice(&DEST_RVA.to_le_bytes());
    file[sec_table + 36..sec_table + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    file[sec_table + 40 + 36..sec_table + 40 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    // ...and give section 0 raw data, so nothing reserves memory to unfold into.
    file[sec_table + 16..sec_table + 20].copy_from_slice(&0x200u32.to_le_bytes());
    file[sec_table + 20..sec_table + 24].copy_from_slice(&0x400u32.to_le_bytes());
    file[sec_table + 8..sec_table + 12].copy_from_slice(&0x200u32.to_le_bytes());
    // An ordinary function prologue at the entry point rather than the stub's
    // `mov esi, imm32`, which is a packer signature in its own right.
    file[0x400..0x404].copy_from_slice(&[0x55, 0x8b, 0xec, 0xc3]);

    assert!(
        !is_pepack(&file),
        "an ordinary executable must not be routed to the unpacker"
    );
}

#[cfg(feature = "pe-emu")]
#[test]
fn emulation_respects_the_extraction_budget() {
    // A tight per-member cap must be honoured: the emulator may not hand back a
    // buffer larger than the budget allows.
    const MARKER: &[u8] = b"EXAV_BUDGETED";
    let plain = payload_of(MARKER, 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x11).collect();
    let file = packed_pe(&decrypt_stub(cipher.len() as u32, 0x11), &cipher);

    let mut limits = Limits::default();
    limits.max_buffer_bytes = 0x2000;
    limits.max_extracted_bytes = 0x2000;
    let mut b = Budget::new(limits);
    // Two pages cannot hold the emulated process, so the stub is not run and
    // the limit says so.
    let hit = extract(Format::PePacked, &file, &mut b)
        .expect_err("a stub that was not run is a limit, not a clean scan");
    assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
}

/// A stub that writes one byte to each of 21 pages of the image (84 KiB, past
/// the floor for a partial reconstruction), waits `delay` instructions, then
/// either jumps into what it wrote or spins.
fn paging_stub(delay: u32, spin: bool) -> Vec<u8> {
    paging_stub_from(0, delay, spin)
}

/// [`paging_stub`] that leaves the first `skip` pages of the destination
/// section unwritten.
fn paging_stub_from(skip: u32, delay: u32, spin: bool) -> Vec<u8> {
    let first = IMAGE_BASE + DEST_RVA + 0x800 + skip * 0x1000;
    let mut stub: Vec<u8> = vec![0xb0, 0x90]; // mov al, 0x90
    stub.push(0xbf); // mov edi, first
    stub.extend_from_slice(&first.to_le_bytes());
    stub.push(0xb9); // mov ecx, 21
    stub.extend_from_slice(&21u32.to_le_bytes());
    // mov [edi], al ; add edi, 0x1000 ; loop back
    stub.extend_from_slice(&[0x88, 0x07, 0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, 0xe2, 0xf6]);
    stub.push(0xb9); // mov ecx, delay
    stub.extend_from_slice(&delay.to_le_bytes());
    stub.extend_from_slice(&[0xe2, 0xfe]); // loop $
    if spin {
        stub.extend_from_slice(&[0xeb, 0xfe]); // jmp $
    } else {
        let jmp_at = IMAGE_BASE + STUB_RVA + stub.len() as u32;
        stub.push(0xe9);
        stub.extend_from_slice(&first.wrapping_sub(jmp_at + 5).to_le_bytes());
    }
    stub
}

/// The names of the members a walk of `file` visited, and how it ended.
fn walked(file: &[u8], limits: Limits) -> (Vec<String>, Result<Option<()>, exav_unpack::LimitHit>) {
    let mut names = Vec::new();
    let mut b = Budget::new(limits);
    let end = walk::<()>(Format::PePacked, &file, &mut b, &mut |meta, _, _| {
        names.push(meta.name.clone());
        None
    });
    (names, end)
}

/// The scanner's per-stub budgets are the emulator's own defaults, so a run
/// from the command line or the library and a scan are bounded alike.
#[cfg(feature = "pe-emu")]
#[test]
fn the_per_stub_budgets_are_the_emulators_defaults() {
    let (l, e) = (Limits::default(), exav_pe_emu::EmuLimits::default());
    assert_eq!(l.max_pe_stub_steps, e.max_ticks);
    assert_eq!(l.max_pe_idle_steps, e.max_idle_ticks);
}

/// A run the per-stub budget cuts short is not a clean scan: the partial image
/// is still handed over, then the scan ends on the limit, named by its flag.
#[test]
fn a_stub_cut_by_the_stub_budget_is_limits_exceeded_with_its_partial_image_scanned() {
    let file = packed_pe(&paging_stub(100_000, false), &[0; 0x8000]);
    let mut limits = Limits::default();
    limits.max_pe_stub_steps = 10_000;
    let (names, end) = walked(&file, limits);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with("-emulated-partial"), "{names:?}");
    let hit = end.expect_err("the cut is a limit, not a clean scan");
    assert!(!hit.is_corrupt());
    assert!(hit.reason.contains("--max-pe-stub-steps"), "{}", hit.reason);

    // The scan-wide budget, when it is the one that ran out, names its own flag.
    let mut limits = Limits::default();
    limits.max_pe_emulation_steps = 10_000;
    let hit = walked(&file, limits).1.expect_err("a limit");
    assert!(
        hit.reason.contains("--max-pe-emulation-steps"),
        "{}",
        hit.reason
    );
}

/// A stub that reaches its own budget and what is left of the scan's at once
/// is not let on by raising either alone, so the limit names both flags.
#[test]
fn a_stub_cut_by_both_step_budgets_names_both() {
    let file = packed_pe(&paging_stub(100_000, false), &[0; 0x8000]);
    let mut limits = Limits::default();
    limits.max_pe_stub_steps = 10_000;
    limits.max_pe_emulation_steps = 10_000;
    let hit = walked(&file, limits).1.expect_err("a limit");
    assert!(!hit.is_corrupt());
    assert!(
        hit.reason.contains("--max-pe-stub-steps")
            && hit.reason.contains("--max-pe-emulation-steps"),
        "{}",
        hit.reason
    );
}

/// `off` (`u64::MAX`) lets the same stub run to its end, as the defaults do.
#[test]
fn off_lets_a_stub_reach_its_end() {
    let file = packed_pe(&paging_stub(100_000, false), &[0; 0x8000]);
    let mut limits = Limits::default();
    limits.max_pe_stub_steps = u64::MAX;
    limits.max_pe_idle_steps = u64::MAX;
    let (names, end) = walked(&file, limits);
    assert!(end.expect("no limit hit").is_none());
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with("-emulated"), "{names:?}");

    let (names, end) = walked(&file, Limits::default());
    assert!(end.expect("no limit hit").is_none());
    assert!(names[0].ends_with("-emulated"), "{names:?}");
}

/// A stub that spins without writing a new page is stopped by the idle window,
/// well before its step budget. When it had written every page of the section
/// it was filling that is not a limit reached: the image is scanned and the
/// scan ends clean. Without the window the same stub runs into the step
/// budget.
#[test]
fn a_tiny_idle_window_stops_a_stub_that_spins() {
    let file = packed_pe(&paging_stub(1, true), &[0; 0x8000]);
    let mut limits = Limits::default();
    limits.max_pe_stub_steps = 200_000;
    limits.max_pe_idle_steps = 5_000;
    let (names, end) = walked(&file, limits);
    assert!(
        end.expect("an idle stop with the image written is not a limit hit")
            .is_none()
    );
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with("-emulated-partial"), "{names:?}");

    let mut limits = Limits::default();
    limits.max_pe_stub_steps = 200_000;
    limits.max_pe_idle_steps = u64::MAX;
    let hit = walked(&file, limits)
        .1
        .expect_err("the step budget ends it");
    assert!(hit.reason.contains("--max-pe-stub-steps"), "{}", hit.reason);
}

/// The same stub with a page of the destination section left unwritten has not
/// finished its image: the idle window ending the run is a limit, named by its
/// flag, after the partial image is scanned.
#[test]
fn a_stub_idle_with_its_image_unfinished_is_limits_exceeded() {
    let file = packed_pe(&paging_stub_from(1, 1, true), &[0; 0x8000]);
    let mut limits = Limits::default();
    limits.max_pe_stub_steps = 200_000;
    limits.max_pe_idle_steps = 5_000;
    let (names, end) = walked(&file, limits);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with("-emulated-partial"), "{names:?}");
    let hit = end.expect_err("an idle stop with the image unfinished is a limit");
    assert!(!hit.is_corrupt(), "{hit:?}");
    assert!(hit.reason.contains("--max-pe-idle-steps"), "{}", hit.reason);
}

/// The emulator's memory is a quarter of `--max-object-bytes`, in pages. A stub
/// that does not fit is not run, and that is a limit named by its flag, not a
/// clean scan of the packed bytes.
#[cfg(feature = "pe-emu")]
#[test]
fn a_stub_that_does_not_fit_the_page_budget_is_limits_exceeded() {
    const MARKER: &[u8] = b"EXAV_PE_PAGE_BUDGET_PAYLOAD";
    let plain = payload_of(MARKER, 0xc000);
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
    let file = packed_pe(&decrypt_stub(cipher.len() as u32, 0x5a), &cipher);

    // Room for the emulated process and the stub: it is unpacked.
    let mut limits = Limits::default();
    limits.max_buffer_bytes = 12 << 20;
    let (names, end) = walked(&file, limits);
    assert!(end.expect("it fits").is_none());
    assert_eq!(names, ["runtime-emulated"]);

    // Not enough for the process the stub runs in: the run never starts.
    let mut limits = Limits::default();
    limits.max_buffer_bytes = 8 << 20;
    let hit = walked(&file, limits)
        .1
        .expect_err("a stub that was not run is a limit, not a clean scan");
    assert!(!hit.is_corrupt(), "{hit:?}");
    assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);

    // The total the scan may hold is what bounds it when it is the smaller.
    let mut limits = Limits::default();
    limits.max_extracted_bytes = 2 << 20;
    let hit = walked(&file, limits).1.expect_err("a limit");
    assert!(
        hit.reason.contains("--max-extracted-bytes"),
        "{}",
        hit.reason
    );
}

/// The same limit when it ends a run that had started: the stub rewrites 21
/// pages, then pushes until its stack outgrows the pages it was given. What it
/// rebuilt is scanned, then the scan ends on the limit.
#[cfg(feature = "pe-emu")]
#[test]
fn a_stub_cut_by_the_page_budget_is_limits_exceeded_with_its_partial_image_scanned() {
    let mut stub = paging_stub(1, true);
    // `jmp $` becomes `push eax ; jmp -3`.
    let end = stub.len() - 2;
    stub.splice(end.., [0x50, 0xeb, 0xfd]);
    let file = packed_pe(&stub, &[0; 0x8000]);

    let mut limits = Limits::default();
    limits.max_buffer_bytes = 10240 << 10;
    let (names, end) = walked(&file, limits);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with("-emulated-partial"), "{names:?}");
    let hit = end.expect_err("the cut is a limit, not a clean scan");
    assert!(!hit.is_corrupt(), "{hit:?}");
    assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);

    // With room for the stack to grow the stub is cut by the idle window or
    // the step budget instead, as before.
    let mut limits = Limits::default();
    limits.max_pe_stub_steps = 200_000;
    let hit = walked(&file, limits).1.expect_err("a limit");
    assert!(!hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
}

/// A PE packed twice. The inner layer is the shape of [`packed_pe`], in
/// sections that exist only in memory; the outer stub decrypts the inner
/// stub and its payload into them and jumps to the inner stub, so what it
/// leaves is a packed PE again.
#[cfg(feature = "pe-emu")]
fn packed_twice(plain: &[u8], inner_key: u8, outer_key: u8) -> Vec<u8> {
    let cipher: Vec<u8> = plain.iter().map(|b| b ^ inner_key).collect();
    let inner = packed_pe(&decrypt_stub(cipher.len() as u32, inner_key), &cipher);
    // The inner stub section, as packed_pe lays it out in the file.
    let sealed: Vec<u8> = inner[0x400..].iter().map(|b| b ^ outer_key).collect();

    const OUTER_RVA: u32 = 0x20000;
    let payload_va = IMAGE_BASE + OUTER_RVA + PAYLOAD_OFF as u32;
    let mut stub: Vec<u8> = vec![0xbe];
    stub.extend_from_slice(&payload_va.to_le_bytes());
    stub.push(0xbf);
    stub.extend_from_slice(&(IMAGE_BASE + STUB_RVA).to_le_bytes());
    stub.push(0xb9);
    stub.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
    stub.extend_from_slice(&[0xac, 0x34, outer_key, 0xaa, 0xe2, 0xfa]);
    let jmp_at = IMAGE_BASE + OUTER_RVA + stub.len() as u32;
    let rel = (IMAGE_BASE + STUB_RVA).wrapping_sub(jmp_at + 5) as i32;
    stub.push(0xe9);
    stub.extend_from_slice(&rel.to_le_bytes());

    let (pe_off, opt_size, raw) = (0x80usize, 0xe0usize, 0x400usize);
    let table = pe_off + 24 + opt_size;
    let section_len = PAYLOAD_OFF + sealed.len();
    let mut d = vec![0u8; raw + section_len];
    d[..2].copy_from_slice(b"MZ");
    d[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    d[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
    d[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes());
    d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = coff + 20;
    d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    d[opt + 16..opt + 20].copy_from_slice(&OUTER_RVA.to_le_bytes());
    d[opt + 28..opt + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    d[opt + 56..opt + 60].copy_from_slice(&0x2_2000u32.to_le_bytes());
    d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    // The inner layer's destination and stub section, in memory only.
    d[table..table + 5].copy_from_slice(b".text");
    d[table + 8..table + 12].copy_from_slice(&DEST_VSIZE.to_le_bytes());
    d[table + 12..table + 16].copy_from_slice(&DEST_RVA.to_le_bytes());
    d[table + 36..table + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
    let s_inner = table + 40;
    d[s_inner..s_inner + 8].copy_from_slice(b".stub\0\0\0");
    d[s_inner + 8..s_inner + 12].copy_from_slice(&(section_len as u32).to_le_bytes());
    d[s_inner + 12..s_inner + 16].copy_from_slice(&STUB_RVA.to_le_bytes());
    d[s_inner + 36..s_inner + 40].copy_from_slice(&0xe000_0060u32.to_le_bytes());
    let s1 = table + 80;
    d[s1..s1 + 6].copy_from_slice(b".outer");
    d[s1 + 8..s1 + 12].copy_from_slice(&(section_len as u32).to_le_bytes());
    d[s1 + 12..s1 + 16].copy_from_slice(&OUTER_RVA.to_le_bytes());
    d[s1 + 16..s1 + 20].copy_from_slice(&(section_len as u32).to_le_bytes());
    d[s1 + 20..s1 + 24].copy_from_slice(&(raw as u32).to_le_bytes());
    d[s1 + 36..s1 + 40].copy_from_slice(&0xe000_0060u32.to_le_bytes());
    d[raw..raw + stub.len()].copy_from_slice(&stub);
    d[raw + PAYLOAD_OFF..].copy_from_slice(&sealed);
    d
}

/// What the walk opens a dump as: the image of a program packed twice is read
/// again, and the one under it, whose entry point is the program's, is not.
#[cfg(feature = "pe-emu")]
#[test]
fn a_dump_still_packed_is_unpacked_again() {
    use exav_unpack::tree::{Typed, Typing, type_object};
    const MARKER: &[u8] = b"EXAV_PE_PACKED_TWICE";
    let typed = |data: &[u8]| type_object(&Typing::default(), &data, u64::MAX);
    let file = packed_twice(&payload_of(MARKER, 0xc000), 0x5a, 0x33);

    let outer = unpack(&file);
    assert_eq!(outer.len(), 1, "the outer layer's image");
    assert_eq!(outer[0].name, "runtime-emulated");
    assert!(
        !outer[0].data.windows(MARKER.len()).any(|w| w == MARKER),
        "the program is still under the inner stub"
    );
    assert!(
        matches!(typed(&outer[0].data), Typed::Container(Format::PePacked)),
        "the image of the outer layer is packed"
    );

    let inner = unpack(&outer[0].data);
    assert_eq!(inner.len(), 1, "the inner layer's image");
    assert!(
        inner[0].data.windows(MARKER.len()).any(|w| w == MARKER),
        "the program"
    );
    assert!(
        matches!(typed(&inner[0].data), Typed::Plain),
        "the program's own image is not run again"
    );
}

/// A stub that stops before it starts the program, for no limit, leaves a
/// member that says so, after what was recovered.
#[cfg(feature = "pe-emu")]
#[test]
fn a_stub_that_stops_short_is_reported_with_its_reason() {
    // The jump to the program replaced: by `ud2`, then by `ret`.
    for (last, why) in [
        (&[0x0f, 0x0b][..], "instruction the emulator does not run"),
        (&[0xc3][..], "exited before it started the program"),
    ] {
        let mut stub = paging_stub(1, false);
        stub.truncate(stub.len() - 5);
        stub.extend_from_slice(last);
        let file = packed_pe(&stub, &[0; 0x8000]);
        let entries = unpack(&file);
        assert_eq!(entries.len(), 2, "{why}");
        assert_eq!(entries[0].name, "runtime-emulated-partial");
        assert_eq!(entries[1].name, "runtime-packed program");
        let reason = entries[1].unsupported.expect("unsupported");
        assert!(reason.contains(why), "{reason}");

        // A named packer with nothing recovered gives the same cause.
        let mut file = packed_pe(last, &[0; 0x8000]);
        file[0x80 + 24 + 0xe0..][..8].copy_from_slice(b".nsp0\0\0\0");
        let entries = unpack(&file);
        assert_eq!(entries.len(), 1, "{why}");
        assert_eq!(entries[0].name, "NsPack-packed image");
        let reason = entries[0].unsupported.expect("unsupported");
        assert!(reason.contains(why), "{reason}");
    }
}

/// A stub that places `count` programs of 4 KiB in memory it allocates, all
/// the same unless `distinct`, then ends with `last`.
#[cfg(feature = "pe-emu")]
fn placing_stub(count: u32, distinct: bool, last: &[u8]) -> Vec<u8> {
    const DATA_RVA: u32 = STUB_RVA + PAYLOAD_OFF as u32;
    let data_va = IMAGE_BASE + DATA_RVA;
    let template = data_va + 0x200;
    let mut stub = vec![0xbb]; // mov ebx, count
    stub.extend_from_slice(&count.to_le_bytes());
    let top = stub.len();
    // VirtualAlloc(0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    stub.extend_from_slice(&[0x6a, 0x04, 0x68, 0x00, 0x30, 0x00, 0x00]);
    stub.extend_from_slice(&[0x68, 0x00, 0x10, 0x00, 0x00, 0x6a, 0x00]);
    stub.extend_from_slice(&[0xff, 0x15]); // call [VirtualAlloc]
    stub.extend_from_slice(&(data_va + 0x40).to_le_bytes());
    stub.extend_from_slice(&[0x89, 0xc7, 0xbe]); // mov edi, eax ; mov esi,
    stub.extend_from_slice(&template.to_le_bytes());
    stub.extend_from_slice(&[0xb9, 0x00, 0x04, 0x00, 0x00, 0xf3, 0xa4]); // rep movsb
    if distinct {
        stub.extend_from_slice(&[0x89, 0x98, 0x00, 0x03, 0x00, 0x00]); // mov [eax+0x300], ebx
    }
    stub.push(0x4b); // dec ebx
    let back = top as i32 - (stub.len() as i32 + 2);
    stub.extend_from_slice(&[0x75, back as u8]); // jnz
    stub.extend_from_slice(last);
    stub
}

/// The file of [`placing_stub`]: the import of `VirtualAlloc` and the headers
/// of the program it places.
#[cfg(feature = "pe-emu")]
fn placing_pe(stub: &[u8]) -> Vec<u8> {
    const DATA_RVA: u32 = STUB_RVA + PAYLOAD_OFF as u32;
    let mut data = vec![0u8; 0x600];
    let mut put = |at: usize, b: &[u8]| data[at..at + b.len()].copy_from_slice(b);
    put(0x0c, &(DATA_RVA + 0x60).to_le_bytes()); // library name
    put(0x10, &(DATA_RVA + 0x40).to_le_bytes()); // address table
    put(0x40, &(DATA_RVA + 0x80).to_le_bytes());
    put(0x60, b"kernel32.dll\0");
    put(0x82, b"VirtualAlloc\0");
    put(0x200, &packed_pe(&[0xc3], &[])[..0x400]);
    let mut file = packed_pe(stub, &data);
    let opt = 0x80 + 24;
    file[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    file[opt + 104..opt + 108].copy_from_slice(&DATA_RVA.to_le_bytes());
    file[opt + 108..opt + 112].copy_from_slice(&40u32.to_le_bytes());
    file
}

/// A loader that places the program in memory it allocated and enters it
/// there has finished, whatever the program does next.
#[cfg(feature = "pe-emu")]
#[test]
fn entering_a_program_placed_in_memory_finishes_the_unpacking() {
    // Put `ud2` at the placed program's entry point, 0x800, and jump there.
    let enter = [
        0x66, 0xc7, 0x80, 0x00, 0x08, 0x00, 0x00, 0x0f, 0x0b, // mov word [eax+0x800]
        0x05, 0x00, 0x08, 0x00, 0x00, // add eax, 0x800
        0xff, 0xe0, // jmp eax
    ];
    let mut file = placing_pe(&placing_stub(1, false, &enter));
    // The template the stub copies is at 0x200 of its data.
    let entry = 0x400 + PAYLOAD_OFF + 0x200 + 0x80 + 24 + 16;
    file[entry..entry + 4].copy_from_slice(&0x800u32.to_le_bytes());

    let entries = unpack(&file);
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["runtime-emulated-allocation-0"]);
}

/// Every program a stub places in memory is a member, each once, and a general
/// limit that stops them is reported as for any member.
#[cfg(feature = "pe-emu")]
#[test]
fn every_program_placed_in_memory_is_a_member_within_the_limits() {
    let ret = &[0xc3][..];
    let (names, end) = walked(&placing_pe(&placing_stub(20, true, ret)), Limits::default());
    assert!(end.expect("no limit").is_none());
    assert_eq!(names.len(), 20, "{names:?}");
    assert!(names.iter().all(|n| n.contains("-emulated-allocation-")));

    let (names, end) = walked(
        &placing_pe(&placing_stub(20, false, ret)),
        Limits::default(),
    );
    assert!(end.expect("no limit").is_none());
    assert_eq!(names.len(), 1, "identical programs: {names:?}");

    // Thousands of them cost what the limits allow.
    let many = placing_pe(&placing_stub(3000, true, ret));
    let mut limits = Limits::default();
    limits.max_members = 100;
    let (names, end) = walked(&many, limits);
    assert!(names.len() < 100, "{}", names.len());
    let hit = end.expect_err("the member limit");
    assert!(hit.reason.contains("file count"), "{}", hit.reason);

    let mut limits = Limits::default();
    limits.max_extracted_bytes = 1 << 20;
    let (names, end) = walked(&many, limits);
    assert!(names.len() <= 256, "{}", names.len());
    let hit = end.expect_err("the extraction total");
    assert!(
        hit.reason.contains("--max-extracted-bytes"),
        "{}",
        hit.reason
    );

    // A stub that then stops short says so after its programs.
    let entries = unpack(&placing_pe(&placing_stub(2, true, &[0x0f, 0x0b])));
    assert_eq!(entries.len(), 3);
    assert!(entries[2].unsupported.is_some());
}
