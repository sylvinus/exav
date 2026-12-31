//! PE runtime-packer unpacking.
//!
//! Many Windows malware families ship packed by a runtime packer that wraps the
//! original image in a small decompressor stub; the on-disk bytes are the packed
//! form, so signatures on the *original* code only match once the payload is
//! decompressed. UPX is handled separately (see `upx.rs`). This module covers
//! the next tier of common packers.
//!
//! Two routes:
//!
//! * **Everything that looks packed**: Petite, FSG, NsPack, Aspack, MEW, Upack,
//!   wwpack32, PeSpin, Yoda's Cryptor, MPRESS, and packers with no name at all.
//!   Their stubs are *run*, under the bounded x86 interpreter in `exav-pe-emu`,
//!   which captures the image the stub rebuilds. Whatever scheme a packer uses,
//!   it has to reconstruct the original program in memory before it can jump to
//!   it, and that is what this catches. A dump is emitted only if it reads back
//!   as a PE.
//!
//! * **Virtualizing protectors**: VMProtect, Themida, Enigma. Never emulated.
//!   The functions they virtualize were translated to a private bytecode at
//!   build time and never exist as native code in memory. The rest of the
//!   protected image is not unpacked either: public unpackers recover Themida's
//!   entry point and imports when no function is virtualized, but exav has no
//!   such unpacker. Reported instead, as unscannable.
//!
//! A packed file that survives both (or any, in a build without the `pe-emu`
//! feature) is reported `unsupported` (→ `Unscannable`) rather than passed
//! over: the packed bytes were scanned, the image the stub would unfold was
//! not, and a scanner that stays quiet about that has produced a silent clean.
//!
//! `#![forbid(unsafe_code)]` (crate root): all PE parsing is bounds-checked and
//! returns `None`/empty rather than panicking on malformed input.

use crate::LimitHit;
use crate::source::ByteSource;
use crate::{Budget, Entry};
use exav_pe_emu::pe::imports;
use exav_pe_emu::pe::{
    self as reader, LOADER_MAX_SECTIONS, PE32, PE32_PLUS, Reading, RvaMap, Section, Unread, field,
};
#[cfg(feature = "pe-emu")]
use exav_pe_emu::pe::{Coff, slice_window};

#[cfg(feature = "pe-emu")]
use exav_pe_emu as x86;

#[cfg(feature = "pe-emu")]
/// Run the emulator over `data` and summarise the outcome. Exposed (hidden) for
/// the `pepack_emu` example, which is how a stub that does not unpack gets
/// triaged: the summary names the instruction, export or fault that stopped it.
pub(crate) fn emulate_pe(
    data: &[u8],
    max_ticks: u64,
    max_idle_ticks: u64,
    trace: bool,
) -> (String, Vec<(String, Vec<u8>)>) {
    let limits = x86::run::EmuLimits {
        max_ticks,
        max_idle_ticks,
        trace,
        ..Default::default()
    };
    let r = crate::profile::timed("emu", data.len() as u64, || x86::run::unpack(data, &limits));
    let mut line = format!(
        "ticks={} dirty={}KiB stop={}",
        r.ticks,
        r.dirty_bytes / 1024,
        r.stop
    );
    line.push_str(&format!(" idle_stop={} filled={}", r.idle_stop, r.filled));
    if !r.missing_apis.is_empty() {
        line.push_str(&format!(" missing={:?}", r.missing_apis));
    }
    if !r.extra.is_empty() {
        line.push_str(&format!(" allocated_images={}", r.extra.len()));
    }
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(u) = r.unpacked {
        line.push_str(&format!(
            " dump={}KiB oep={:#x} reached_oep={}",
            u.data.len() / 1024,
            u.oep_rva,
            u.reached_oep
        ));
        out.push(("unpacked".to_string(), u.data));
    }
    for (i, e) in r.extra.into_iter().enumerate() {
        out.push((format!("allocation-{i}"), e));
    }
    for c in &r.api_calls {
        line.push_str("\n  api  ");
        line.push_str(c);
    }
    for t in &r.tail {
        line.push_str("\n    ");
        line.push_str(t);
    }
    (line, out)
}

/// A PE file as packer detection and stream location see it: its headers and
/// the import and CLR data directories the packed-shape heuristics read. The
/// headers come from the reader in `exav_pe_emu::pe`, which is built without the
/// emulator, so *detecting* a packed file (and reporting it) works in a build
/// with the emulator compiled out.
struct Pe<'a> {
    data: &'a [u8],
    headers: reader::Pe,
    entry_point: u32,
    file_alignment: u32,
    /// Where an address in memory is in the file, as the loader has it.
    map: RvaMap,
    import_rva: u32,
    clr_rva: u32,
}

#[inline]
fn u32_le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(o)?,
        *d.get(o + 1)?,
        *d.get(o + 2)?,
        *d.get(o + 3)?,
    ]))
}

impl<'a> Pe<'a> {
    /// Parse the PE headers. Returns `None` if the bytes are not a PE that
    /// packer detection reads: PE32 or PE32+, with 1 to 96 sections all in
    /// the file.
    fn parse(data: &'a [u8]) -> Option<Pe<'a>> {
        let headers = reader::Pe::read(&|off, len| ByteSource::window(data, off, len))?;
        let optional = headers.optional.as_ref()?;
        if !(1..=LOADER_MAX_SECTIONS).contains(&usize::from(headers.section_count))
            || headers.sections_cut
            || (optional.magic != PE32 && optional.magic != PE32_PLUS)
        {
            return None;
        }
        let directory = |i: usize| headers.directory_in_header(i).map_or(0, |d| d.address);
        Some(Pe {
            data,
            entry_point: optional.entry_point,
            file_alignment: optional.file_alignment,
            map: RvaMap::new(&headers, Reading::Loader),
            import_rva: directory(field::DIRECTORY_IMPORT),
            clr_rva: directory(field::DIRECTORY_CLR),
            headers,
        })
    }

    /// File offset for an RVA, if it lands inside a section's raw data and
    /// the file has it.
    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        self.map.offset(rva).filter(|&off| off <= self.data.len())
    }
}

/// Recognised PE runtime packers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packer {
    Nspack,
    Petite,
    Fsg,
    Aspack,
    Mew,
    Upack,
    WwPack,
    PeSpin,
    Yoda,
    /// A UPX-sectioned image the real UPX path declined, normally because the
    /// `PackHeader` was stripped or patched, a routine anti-unpack move. Its
    /// stub is run like any other, and a file it recovers nothing from is
    /// reported. Ordinary UPX still goes to `upx.rs`, which is tried first.
    UpxStripped,
    /// MPRESS (`.MPRESS1`/`.MPRESS2`). Its stub is run like any other.
    Mpress,
    /// Commercial **protectors** that virtualize code rather than merely
    /// compress it: the protected functions are translated into a bespoke
    /// bytecode at protect time and interpreted at runtime, so their original
    /// instructions are *destroyed*, not hidden, and no emulator recovers them.
    /// What a protector leaves outside the virtualized functions (Themida's
    /// whole-program protection, for one) is not unpacked by exav either.
    /// Staying silent about these files would read as "looked and found
    /// nothing", so they are reported.
    VmProtect,
    Themida,
    Enigma,
}

impl Packer {
    /// Whether this is a virtualizing protector rather than a compressor. The
    /// distinction changes what exav can truthfully say: a compressor hides content
    /// that could in principle be recovered, a virtualizer leaves nothing to
    /// recover in the functions it virtualizes.
    fn is_virtualizer(self) -> bool {
        matches!(self, Packer::VmProtect | Packer::Themida | Packer::Enigma)
    }
}

/// Case-insensitive comparison of a section name against a marker, ignoring the
/// NUL padding a PE section name carries.
fn ieq(name: &[u8; 8], want: &[u8]) -> bool {
    let n: &[u8] = name.split(|&b| b == 0).next().unwrap_or(&[]);
    n.eq_ignore_ascii_case(want)
}

/// Identify the packer from section-name and entry-point signatures. Kept
/// conservative (strong markers only) to avoid mis-flagging ordinary PEs; a
/// miss just means the file is scanned raw, exactly as before.
fn identify(pe: &Pe) -> Option<Packer> {
    // Section-name markers: the most reliable signal for these packers.
    for s in &pe.headers.sections {
        let n = &s.name;
        if starts_with(n, b"UPX0") || starts_with(n, b"UPX1") || starts_with(n, b".UPX") {
            return Some(Packer::UpxStripped);
        }
        if starts_with(n, b".MPRESS") {
            return Some(Packer::Mpress);
        }
        // Virtualizing protectors. Section names are the standard marker and are
        // matched case-insensitively for Themida, which ships them capitalised
        // (`Themida`), lowercase (`.themida`) and under its WinLicense branding
        // (`WinLicen`/`.winlice`) depending on build.
        if starts_with(n, b".vmp0") || starts_with(n, b".vmp1") || starts_with(n, b".vmp2") {
            return Some(Packer::VmProtect);
        }
        if ieq(n, b"themida") || ieq(n, b".themida") || ieq(n, b"winlicen") || ieq(n, b".winlice") {
            return Some(Packer::Themida);
        }
        if starts_with(n, b".enigma") {
            return Some(Packer::Enigma);
        }
        if starts_with(n, b".nsp") || eq8(n, b"nsp0\0\0\0\0") {
            return Some(Packer::Nspack);
        }
        if starts_with(n, b".aspack") || starts_with(n, b".adata") {
            return Some(Packer::Aspack);
        }
        if starts_with(n, b".petite") {
            return Some(Packer::Petite);
        }
        if starts_with(n, b"MEW") || starts_with(n, b".MEW") {
            return Some(Packer::Mew);
        }
        if starts_with(n, b".WWP") || starts_with(n, b".WWPACK") {
            return Some(Packer::WwPack);
        }
        if starts_with(n, b".taz") {
            return Some(Packer::PeSpin);
        }
        if starts_with(n, b".yP") || starts_with(n, b".y0da") {
            return Some(Packer::Yoda);
        }
        if starts_with(n, b".Upack") || starts_with(n, b".ByDwing") {
            return Some(Packer::Upack);
        }
    }
    // Entry-point signature for FSG (which strips section names). FSG 2.0 stubs
    // begin the decompressor with a distinctive load of the packed-source and
    // destination pointers. Match at the entry-point file offset only.
    if let Some(off) = pe.rva_to_off(pe.entry_point)
        && let Some(win) = crate::bytes::at(pe.data, off, 2)
    {
        // `BE xx xx xx xx` (mov esi, imm32) is the canonical FSG 2.0 stub
        // opener; require it to sit right at the entry point.
        if win[0] == 0xBE && fsg_stub_plausible(pe, off) {
            return Some(Packer::Fsg);
        }
    }
    None
}

/// Extra confirmation for the FSG entry-point heuristic: the stub is tiny and
/// the entry point lies in the last section (FSG relocates execution there).
/// Keeps the single-byte `BE` opcode from matching arbitrary PEs.
fn fsg_stub_plausible(pe: &Pe, ep_off: usize) -> bool {
    // The imm32 loaded by `mov esi, imm32` should be a plausible in-image VA.
    let Some(imm) = u32_le(pe.data, ep_off + 1) else {
        return false;
    };
    // A real FSG stub is short; the entry section's raw data is small.
    let ep_section = pe.headers.sections.iter().find(|s| {
        let off = s.raw_pointer as usize;
        // `saturating_add`: `raw_pointer + raw_size` (both attacker-controlled u32s)
        // can overflow a 32-bit usize; a saturated end is a correct upper bound.
        ep_off >= off && ep_off < off.saturating_add(s.raw_size as usize)
    });
    match ep_section {
        Some(s) => imm != 0 && s.raw_size <= 0x400,
        None => false,
    }
}

#[inline]
fn starts_with(name: &[u8; 8], prefix: &[u8]) -> bool {
    name.len() >= prefix.len() && &name[..prefix.len()] == prefix
}
#[inline]
fn eq8(name: &[u8; 8], other: &[u8; 8]) -> bool {
    name == other
}

/// True if `data` is a PE this module should look at: either a named packer, or
/// an image whose shape says a runtime packer built it. Used by the scan path to
/// route the file here (in addition to the raw scan).
pub(crate) fn is_pepack(data: &[u8]) -> bool {
    // An image this emulator already produced must not be fed back into it. It
    // still carries the packer's section names (the names are evidence and are
    // not rewritten), so `identify` would recognise the packer a second time,
    // the second run would find nothing to unpack (the work is already done),
    // and the file would be reported UNSCANNABLE: a successful unpack downgraded
    // by the rescan of its own output. A dump whose entry point is still in a
    // stub (a program packed twice, a linker that aligns files to pages) is
    // not finished and goes through.
    if is_finished_dump(data) {
        return false;
    }
    if Pe::parse(data).and_then(|pe| identify(&pe)).is_some() {
        return true;
    }
    looks_packed(data)
}

/// Whether an image is a finished dump: laid out the way memory is rather than
/// the way a file is, with its entry point in the program and not in a stub.
///
/// The layout is every section's raw offset equal to its virtual address and a
/// file alignment as coarse as the section alignment. That is what a dump looks
/// like: a linker writes 512-byte-aligned raw data at offsets that have
/// nothing to do with the virtual addresses. A few programs are linked so, and
/// a file packed from one has the layout too: only the entry point tells.
fn is_finished_dump(data: &[u8]) -> bool {
    let Some(pe) = Pe::parse(data) else {
        return false;
    };
    let in_memory_layout = pe.file_alignment >= 0x1000
        && pe.headers.sections.len() > 1
        && pe
            .headers
            .sections
            .iter()
            .all(|s| s.raw_size == 0 || s.raw_pointer == s.virtual_address);
    in_memory_layout && !entry_in_stub(&pe)
}

/// Whether the entry point is outside every section (and not zero, which is
/// no entry point), or in a section after the first that no toolchain names:
/// where a packer puts its stub.
fn entry_in_stub(pe: &Pe) -> bool {
    match pe.headers.section_index(pe.entry_point) {
        None => pe.entry_point != 0,
        Some(i) => i != 0 && !is_standard_section(&pe.headers.sections[i].name),
    }
}

/// Whether a PE looks like a runtime-packed image, for the files no named
/// packer matched.
///
/// This is what makes the emulator general rather than a list of packers: most
/// packers can be renamed, restubbed or stripped of their section names, but
/// none of them can hide the *shape* of a packed image. What they all share is
/// that the program on disk is not the program that runs, so the file carries
/// a section far larger in memory than on disk to unfold into, an entry point
/// in a section after the first that no toolchain names, an import table with a handful of
/// entries where a real program has hundreds, and an entry-point section marked
/// writable because the stub writes to itself.
///
/// No single signal decides it. Each one alone appears in honest software (a
/// large `.bss`, a small import table, a compressed resource), so they are
/// scored and a threshold applied. The two strongest describe where execution
/// starts, because that is what a packer cannot fake: its stub has to live with
/// the packed data and write over it, so the entry point ends up somewhere no
/// linker would put it.
///
/// Scored against the 23-packer sample set, ordinary programs land at 0-1 and
/// every packed sample at 2 or above.
///
/// A miss costs nothing (the file is scanned raw, as before); a false hit costs
/// an emulation that finds nothing and reports nothing.
fn looks_packed(data: &[u8]) -> bool {
    let Some(pe) = Pe::parse(data) else {
        return false;
    };
    let Some(ep_idx) = pe.headers.section_index(pe.entry_point) else {
        // An entry point outside every section is itself conclusive: no linker
        // produces that.
        return true;
    };
    let ep = &pe.headers.sections[ep_idx];
    let mut score = 0;

    const WRITABLE: u32 = 0x8000_0000;
    if ep.characteristics & WRITABLE != 0 {
        score += 2;
    }
    // A section no toolchain names: Delphi's entry point is in `.itext`, never
    // in the first section.
    if ep_idx != 0 && !is_standard_section(&ep.name) {
        score += 2;
    }
    // A section whose name no toolchain emits, holding data no toolchain
    // produces: this is the packed payload, sitting in the section the packer
    // added for it. Entropy alone would flag a `.rsrc` full of PNGs, and an odd
    // name alone flags a linker nobody uses; together they are decisive.
    if pe.headers.sections.iter().any(|s| {
        !is_standard_section(&s.name) && s.raw_size >= 0x1000 && section_entropy(s, data) >= 7.0
    }) {
        score += 2;
    }
    if section_entropy(ep, data) >= 7.0 {
        score += 1;
    }
    // A section name generated per build. Packers that add a section either use
    // a fixed marker (`UPX1`, `.aspack`), matched by name elsewhere, or
    // randomise it to defeat exactly that, and a random name is as much of a
    // signature as a fixed one. Compilers do not emit `.OqvPZc8`.
    if pe
        .headers
        .sections
        .iter()
        .any(|s| s.raw_size >= 0x1000 && looks_random_name(&s.name))
    {
        score += 2;
    }
    // A section reserving far more memory than it occupies on disk: the
    // destination the packed payload unfolds into.
    if pe.headers.sections.iter().any(|s| {
        s.raw_size == 0 && s.virtual_size >= 0x1000
            || (s.raw_size > 0
                && s.virtual_size as u64 >= s.raw_size as u64 * 4
                && s.virtual_size >= 0x4000)
    }) {
        score += 1;
    }
    // Almost no imports. A packer resolves what it needs at run time, so the
    // static table holds only what the stub itself calls. A file with no import
    // directory at all is a different thing (a driver, a resource-only DLL)
    // and does not count: two weak signals should not be enough on their own.
    if pe.import_rva != 0 && import_count(&pe, data) <= 6 {
        score += 1;
    }

    // A managed assembly's entry point is a jump into the .NET runtime and its
    // payload is IL, so emulating it reaches nothing, but a *packed* .NET file
    // runs a native stub first and often keeps the original CLR header. Rather
    // than veto those (which lost every Exe32pack sample), the bar is raised:
    // an ordinary managed assembly cannot clear it, and a packed one does so on
    // its packer's own section.
    let bar = if pe.clr_rva != 0 { 4 } else { 2 };
    score >= bar
}

/// Section names any toolchain might emit. Anything else was added by whatever
/// processed the file after the linker.
fn is_standard_section(name: &[u8; 8]) -> bool {
    const KNOWN: &[&[u8]] = &[
        b".text",
        b".data",
        b".rdata",
        b".bss",
        b".idata",
        b".edata",
        b".pdata",
        b".xdata",
        b".rsrc",
        b".reloc",
        b".tls",
        b".crt",
        b".sdata",
        b".didat",
        b".didata",
        b".gfids",
        b".cormeta",
        b".debug",
        b".drectve",
        b".sxdata",
        b".textbss",
        b".itext",
        b".00cfg",
        b".giats",
        b".buildid",
        b".eh_fram",
        b".symtab",
        b".fptable",
        b".rodata",
        b".comment",
        b".note",
        b".init",
        b".fini",
        b"code",
        b"data",
        b"const",
        b"bss",
    ];
    let n: &[u8] = name.split(|&b| b == 0).next().unwrap_or(&[]);
    if n.is_empty() {
        return false;
    }
    // Long names are stored as `/NNN` offsets into the string table.
    if n[0] == b'/' {
        return true;
    }
    let lower: Vec<u8> = n.to_ascii_lowercase();
    KNOWN.iter().any(|k| lower.starts_with(k))
}

/// Whether a section name looks machine-generated rather than chosen: mixed
/// case, and a digit or a second case switch. Deliberately narrow: every
/// convention-following name a toolchain or a named packer uses is one case
/// (`.text`, `.MPRESS1`, `UPX0`, `.aspack`), so only a name that is neither
/// qualifies.
fn looks_random_name(name: &[u8; 8]) -> bool {
    let n: &[u8] = name.split(|&b| b == 0).next().unwrap_or(&[]);
    let n = n.strip_prefix(b".").unwrap_or(n);
    if n.len() < 5 {
        return false;
    }
    let upper = n.iter().filter(|c| c.is_ascii_uppercase()).count();
    let lower = n.iter().filter(|c| c.is_ascii_lowercase()).count();
    let digits = n.iter().filter(|c| c.is_ascii_digit()).count();
    if upper == 0 || lower == 0 {
        return false;
    }
    let switches = n
        .array_windows()
        .filter(|[a, b]| a.is_ascii_lowercase() && b.is_ascii_uppercase())
        .count();
    digits > 0 || switches >= 2
}

/// Shannon entropy of a section's raw bytes, over a bounded sample. Compressed
/// and encrypted data sits at 7.5-8.0; compiled code around 6.
fn section_entropy(s: &Section, data: &[u8]) -> f64 {
    const SAMPLE: usize = 64 << 10;
    let start = s.raw_pointer as usize;
    let end = start
        .saturating_add(s.raw_size as usize)
        .min(data.len())
        .min(start.saturating_add(SAMPLE));
    let Some(bytes) = data.get(start..end) else {
        return 0.0;
    };
    if bytes.len() < 256 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    -counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

/// Number of imported functions declared in the file's import table, capped:
/// the question is only "few or many".
fn import_count(pe: &Pe, data: &[u8]) -> u32 {
    const CAP: u32 = 64;
    let Some(dir) = pe
        .headers
        .directory_in_header(field::DIRECTORY_IMPORT)
        .filter(|dir| dir.address != 0)
    else {
        return 0;
    };
    // A thunk takes 4 bytes of the file and `FUNCTION_COST` of memory: a table
    // that takes more of it than that per byte of the file is made of
    // descriptors that share their thunks, and lists more than the cap.
    let room = data.len().saturating_mul(imports::FUNCTION_COST / 4);
    let table = imports::read(
        data,
        dir,
        &|rva| pe.rva_to_off(rva),
        pe.headers.is_64(),
        room,
    );
    match table {
        Ok(table) => {
            let total: usize = table.libraries.iter().map(|l| l.functions.len()).sum();
            u32::try_from(total).map_or(CAP, |total| total.min(CAP))
        }
        Err(Unread::TooLarge) => CAP,
        Err(Unread::Malformed) => 0,
    }
}

/// Attempt to recover and emit the original image from a packed PE, by running
/// its stub. Returns `Ok(None)` when nothing could be safely recovered (the
/// caller still scans the raw bytes).
/// The runtime-packed PE `src`: its stub is run on its image, which is all of
/// it when it is held in memory, else the part up to the end of its last
/// section ([`crate::stream::read_image`]); what follows the image is read from
/// `src`.
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    extract_pepack(src, budget, visit)
}

fn extract_pepack(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    // The emulator maps the image and the packer is told from the bytes at its
    // entry point, so the image is held in memory.
    let Some(image) = crate::stream::read_image(src, budget)? else {
        return Ok(None);
    };
    let data = &*image;
    let Some(pe) = Pe::parse(data) else {
        return Ok(None);
    };
    let identified = identify(&pe);

    // The emulator, for everything except the virtualizers: their virtualized
    // functions never exist as native code in memory, and exav has no unpacker
    // for what they leave outside those, so their stub is not run.
    //
    // `cut` is the limit that ended a run which recovered nothing. It is held
    // until the packer is reported below, so that `--detect packed` can name it.
    let mut why = None;
    #[cfg(feature = "pe-emu")]
    let cut = if identified.is_some_and(Packer::is_virtualizer) {
        None
    } else {
        let label = identified.map(packer_name).unwrap_or(UNNAMED);
        match emulated_unpack_why(data, budget, visit, label, &mut why)? {
            Recovered::Halt => return Ok(Some(())),
            // The archive after the image, and in the image too when the
            // stub did not unfold all of it.
            Recovered::Emitted { complete } => {
                return super::emit_payload(src, !complete, budget, visit);
            }
            Recovered::Nothing => None,
            Recovered::Cut(hit) => Some(hit),
        }
    };
    #[cfg(not(feature = "pe-emu"))]
    let cut = None;

    // Nothing was recovered: the image is unread, so the file is searched whole
    // for an archive, as any executable is.
    let Some(packer) = identified else {
        // Nothing named it and the emulator recovered nothing: the file was
        // routed here on the generic packed-look heuristic, which is a guess.
        // Reporting it unsupported would turn every unusual-but-ordinary PE
        // into an UNSCANNABLE verdict, so it is simply scanned raw. A run a
        // budget cut still ends the scan on that limit.
        let halt = super::emit_payload(src, true, budget, visit)?;
        return crate::end_after_report(halt, cut);
    };
    {
        // Detected, but nothing recovered: no verifiable unpack, and we
        // fabricate nothing. The caller still scans the raw (packed) bytes, so a
        // signature written against the stub still fires; what is NOT examined
        // is the original image the stub will unfold at runtime.
        //
        // That unexamined payload has to be surfaced. Returning `Ok(None)` here
        // let a packed dropper scan as a clean OK, which is the one outcome the
        // scanner must never produce for content that is present but unread.
        // Reported as `unsupported`, so the verdict becomes UNSCANNABLE and the
        // member metadata still feeds `.cdb` matching.
        budget.count_entry()?;
        // The two tiers need different wording, because they are different
        // situations and a scanner that blurs them misleads. A compressor hides
        // an original image that exists and could be recovered; a virtualizer
        // translated the functions it protects at protect time, so those have
        // no native form anywhere: every byte present *was* scanned, but
        // signatures written against native instructions cannot match bytecode
        // for a bespoke VM, and the rest of the image is not unpacked.
        let reason = if packer.is_virtualizer() {
            "executable protected by a code virtualizer: the functions it \
             virtualizes were translated to a private bytecode when the file was \
             built and cannot be recovered, and the rest of the image was not \
             unpacked; the bytes present were scanned, but signatures written \
             against native code cannot match the bytecode"
        } else {
            why.unwrap_or(
                "executable packed with a format exav cannot unpack; \
                 the packed bytes were scanned but the original image was not",
            )
        };
        let e = Entry::unsupported(
            format!("{}-packed image", packer_name(packer)),
            src.len() as u64,
            false,
            reason,
        );
        let halt = match crate::stream::emit_entry(e, budget, visit)? {
            None => super::emit_payload(src, true, budget, visit)?,
            halt => halt,
        };
        crate::end_after_report(halt, cut)
    }
}

/// What an unpacking attempt did, distinguishing "produced nothing" from
/// "produced a member the sink kept going past". A sink that collects every
/// member returns `None` for each one, so without that distinction a
/// successful unpack would be reported as if it had recovered nothing.
#[cfg(feature = "pe-emu")]
pub(crate) enum Recovered {
    Nothing,
    /// What the stub rebuilt was emitted. `complete` when the stub reached the
    /// program's start (or only allocated images), not when the dump is partial.
    Emitted {
        complete: bool,
    },
    /// The visitor stopped the walk.
    Halt,
    /// A budget ended the run, or had run out before it, and nothing was
    /// recovered. The caller reports the packer it identified, then ends the
    /// scan on this limit (`end_after_report`).
    Cut(LimitHit),
}

// The emulator's address space, the dump it produces and the unpacked image
// are a quarter, an eighth and a half of the object limit
// (`Budget::emulator_memory_cap`, `emulator_dump_cap`, `packed_image_cap`).
// An emulation costs all of them at once (the page table while the stub runs,
// and the dump afterwards), and it happens per packed member, at every nesting
// level, on top of everything the enclosing scan is already holding: the
// object limit was set for one buffer and this is three.

/// Run the stub and emit what it rebuilt.
///
/// Three grades of result, named differently because they are different claims:
///
/// * `-emulated`: the stub transferred control to the reconstructed image. The
///   unpack ran to completion and the dump is the original program.
/// * `-emulated-partial`: the run stopped early with a substantial part of the
///   image rewritten. Worth scanning (the decompressed payload is in there), but
///   not the same as "this is the original program".
/// * `-emulated-allocation-N`: a PE image found in memory the stub allocated,
///   which is where a loader that never rewrites its own image puts the payload.
///
/// A run a budget cut short ends in `Err` once its members are emitted, or in
/// `Recovered::Cut` when it had recovered nothing. A run that stopped short
/// for another reason is reported as an unsupported member after what it
/// recovered.
#[cfg(feature = "pe-emu")]
pub(crate) fn emulated_unpack(
    data: &[u8],
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    label: &str,
) -> Result<Recovered, LimitHit> {
    emulated_unpack_why(data, budget, visit, label, &mut None)
}

/// The label of a stub no packer's marks name.
#[cfg(feature = "pe-emu")]
const UNNAMED: &str = "runtime";

/// Why a run that no limit cut did not finish the unpacking, in the words of
/// the report.
#[cfg(feature = "pe-emu")]
fn unfinished_reason(end: x86::End) -> &'static str {
    macro_rules! reason {
        ($why:literal) => {
            concat!(
                "packed executable that could not be unpacked whole: ",
                $why,
                "; the packed bytes were scanned but the original program was not"
            )
        };
    }
    match end {
        x86::End::Exited => reason!("the unpacking code exited before it started the program"),
        x86::End::Instruction => {
            reason!("the unpacking code uses an instruction the emulator does not run")
        }
        x86::End::Call => {
            reason!("the unpacking code calls Windows functions the emulator does not provide")
        }
        x86::End::NotRun => {
            reason!("the emulator could not load it (only 32-bit programs are run)")
        }
        x86::End::ReachedStart => reason!("the rebuilt program could not be written out"),
        x86::End::Steps | x86::End::Idle | x86::End::Memory | x86::End::Fault => {
            reason!("the unpacking code stopped on an error the emulator could not get past")
        }
    }
}

/// [`emulated_unpack`], with `why` set when the unpacking was left unfinished
/// and no limit is the cause.
#[cfg(feature = "pe-emu")]
fn emulated_unpack_why(
    data: &[u8],
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
    label: &str,
    why: &mut Option<&'static str>,
) -> Result<Recovered, LimitHit> {
    budget.count_entry()?;
    let cap = budget.reserve()?.min(budget.packed_image_cap());
    let (memory_cap, dump_cap) = (budget.emulator_memory_cap(), budget.emulator_dump_cap());
    let room = budget.pe_emulation_room();
    if room == 0 {
        return Ok(Recovered::Cut(budget.pe_emulation_exhausted()));
    }
    let stub_steps = budget.limits.max_pe_stub_steps;
    let limits = x86::run::EmuLimits {
        max_ticks: stub_steps.min(room),
        max_idle_ticks: budget.limits.max_pe_idle_steps,
        max_dump: usize::try_from(cap.min(dump_cap)).unwrap_or(usize::MAX),
        max_pages: usize::try_from(cap.min(memory_cap) / exav_pe_emu::PAGE_SIZE as u64)
            .unwrap_or(usize::MAX),
        max_payload_bytes: memory_cap.min(budget.left()),
        ..Default::default()
    };
    let payload_total_cut = budget.left() < memory_cap;
    // Named before the run: what is left of the extraction total changes as
    // members are committed.
    let memory_hit = budget.pe_memory_exhausted(
        (limits.max_pages as u64).saturating_mul(exav_pe_emu::PAGE_SIZE as u64),
        cap > memory_cap,
    );
    let report =
        crate::profile::timed("emu", data.len() as u64, || x86::run::unpack(data, &limits));
    budget.charge_pe_emulation(report.ticks);
    // Any of these ending the run leaves the image incomplete, and
    // the scan says so after the partial image is emitted. The scan-wide step
    // budget is named when it is the smaller, as it is then what ended the run.
    // The memory budget counts only when the stub did not reach the original
    // entry point: a refused page that the stub got past changed nothing. A run
    // that recovered nothing is handed back as `Cut`, so the caller can report
    // the packer before the scan ends. When the stub's budget and what is left
    // of the scan's are the same, both ended it, and both are named: raising
    // one alone would change nothing.
    let steps_cut = report.ticks >= limits.max_ticks;
    let memory_cut = report.extra_too_large
        || (report.out_of_pages && !report.unpacked.as_ref().is_some_and(|u| u.reached_oep));
    // The idle window ending the run is a limit only for an image the stub did
    // not finish writing: a run that has written everything it was filling has
    // lost nothing by stopping.
    let idle_cut = report.idle_stop && !report.filled;
    let payload_cut = report.extra_cut;
    let cut = steps_cut || memory_cut || idle_cut || payload_cut;
    let lost_nothing = report.idle_stop && report.filled;
    let end = report.end;
    // `short` is the reason to report when no limit explains the stop.
    let ended = |budget: &mut Budget,
                 visit: crate::stream::Visit<()>,
                 why: &mut Option<&'static str>,
                 done: Recovered,
                 short: Option<&'static str>| {
        if !cut {
            *why = short;
            let (Some(reason), Recovered::Emitted { .. }) = (short, &done) else {
                return Ok(done);
            };
            budget.count_entry()?;
            // An unnamed packer gives `--detect packed` no name to report.
            let kind = if label == UNNAMED { "program" } else { "image" };
            let e = Entry::unsupported(
                format!("{label}-packed {kind}"),
                data.len() as u64,
                false,
                reason,
            );
            return Ok(match crate::stream::emit_entry(e, budget, visit)? {
                Some(()) => Recovered::Halt,
                None => Recovered::Emitted { complete: false },
            });
        }
        let hit = if steps_cut && room == stub_steps {
            budget.pe_steps_exhausted()
        } else if steps_cut && room < stub_steps {
            budget.pe_emulation_exhausted()
        } else if steps_cut {
            budget.pe_stub_exhausted()
        } else if memory_cut {
            memory_hit.clone()
        } else if payload_cut && payload_total_cut {
            budget.extracted_exhausted()
        } else if payload_cut {
            memory_hit.clone()
        } else {
            budget.pe_idle_exhausted()
        };
        match done {
            Recovered::Nothing => Ok(Recovered::Cut(hit)),
            _ => Err(hit),
        }
    };

    // Payloads the stub built in memory it allocated. Emitted whether or not it
    // also rebuilt its own image: a loader that unfolds the original program
    // into fresh pages and runs it there leaves it *only* here, and nothing
    // else in the scan would ever see it.
    let mut emitted = false;
    for (i, extra) in report.extra.into_iter().enumerate() {
        if !looks_like_pe(&extra) {
            continue;
        }
        budget.count_entry()?;
        budget.commit(extra.len() as u64);
        emitted = true;
        let name = format!("{label}-emulated-allocation-{i}");
        if crate::stream::emit_entry(Entry::new(name, extra), budget, visit)?.is_some() {
            return Ok(Recovered::Halt);
        }
    }

    let fallback = if emitted {
        Recovered::Emitted { complete: true }
    } else {
        Recovered::Nothing
    };
    // With no image of its own: a loader that ran to its exit, or reached a
    // program's start, has finished. Anything recovered or not, otherwise.
    let finished = matches!(end, x86::End::Exited | x86::End::ReachedStart) && emitted;
    let short = (!finished && !lost_nothing).then(|| unfinished_reason(end));
    let Some(unpacked) = report.unpacked else {
        return ended(budget, visit, why, fallback, short);
    };
    // Output gate: only a buffer that reads back as a PE image is emitted. A
    // run that ended mid-decompression leaves the headers intact, so this
    // passes for partial reconstructions too: what it rejects is a dump whose
    // headers the stub overwrote with something else, where there is no way to
    // tell code from rubble.
    if !looks_like_pe(&unpacked.data) {
        return ended(budget, visit, why, fallback, short);
    }
    let reached = unpacked.reached_oep;
    let short = (!reached && !lost_nothing).then(|| unfinished_reason(end));
    let name = if reached {
        format!("{label}-emulated")
    } else {
        format!("{label}-emulated-partial")
    };
    budget.commit(unpacked.data.len() as u64);
    let relaid = relaid(data, &unpacked).map(std::sync::Arc::new);
    let mut entry = Entry::new(name, unpacked.data);
    entry.relaid = relaid;
    if crate::stream::emit_entry(entry, budget, visit)?.is_some() {
        return Ok(Recovered::Halt);
    }
    let done = Recovered::Emitted { complete: reached };
    ended(budget, visit, why, done, short)
}

/// The unpacked program of `packed` as clamscan writes it, for the packers
/// whose layout is known: MEW, Upack and Yoda's Crypter. Each is read from
/// clamscan's output. Its hashes are of no use unless the stub reached the
/// program, whose entry point is in the headers.
#[cfg(feature = "pe-emu")]
fn relaid(packed: &[u8], unpacked: &x86::Unpacked) -> Option<crate::Relaid> {
    if !unpacked.reached_oep {
        return None;
    }
    let pe = Pe::parse(packed)?;
    let member_len = unpacked.data.len();
    let relaid = match identify(&pe) {
        Some(Packer::Mew) => {
            let size = pe.headers.sections.first()?.virtual_size;
            one_section(&pe, unpacked, size)
        }
        // A Upack file names itself in its DOS header, and holds the address
        // of the end of the program at offset 0x1c0.
        found
            if found == Some(Packer::Upack) || packed.get(2..14) == Some(&b"KERNEL32.DLL"[..]) =>
        {
            let first = pe.headers.sections.first()?;
            let base = pe.headers.optional.as_ref()?.image_base;
            let start = u32::try_from(base)
                .ok()?
                .checked_add(first.virtual_address)?;
            let size = u32_le(packed, 0x1c0)?.checked_sub(start)?;
            one_section(&pe, unpacked, size)
        }
        _ => yoda_crypter(&pe, unpacked),
    }?;
    // It is made of the member's bytes and no larger, which bounds it by the
    // limits the member is under.
    let own: usize = relaid.own.iter().map(|(_, b)| b.len()).sum();
    (relaid.len <= member_len && own <= relaid.len).then_some(relaid)
}

/// MEW and Upack: a header of fixed fields, and one section, the first of the
/// packed file, `size` bytes long. The slots the stub bound are as the file
/// loads them.
#[cfg(feature = "pe-emu")]
fn one_section(pe: &Pe, unpacked: &x86::Unpacked, size: u32) -> Option<crate::Relaid> {
    const VA: u32 = 0x1000;
    const RAW: usize = 0x200;
    let first = pe.headers.sections.first()?;
    if first.virtual_address != VA || size == 0 || size > first.virtual_size {
        return None;
    }
    let end = VA.checked_add(size)?;
    let size = size as usize;

    let mut head = vec![0u8; RAW];
    let stub = crate::relaid::clamav_dos_stub()?;
    head[..stub.len()].copy_from_slice(&stub);
    let pe_at = stub.len();
    let opt = pe_at + 24;
    let section = opt + 0xe0;
    let mut set = |at: usize, bytes: &[u8]| head[at..at + bytes.len()].copy_from_slice(bytes);
    set(pe_at, b"PE\0\0");
    set(pe_at + 4, &0x14cu16.to_le_bytes());
    set(pe_at + 6, &1u16.to_le_bytes());
    set(pe_at + 8, b"CLAM");
    set(pe_at + 20, &0xe0u16.to_le_bytes());
    set(pe_at + 22, &0x8f83u16.to_le_bytes());
    set(opt, &PE32.to_le_bytes());
    for (at, value) in [
        (4, 0x1000),
        (8, 0x1000),
        (16, unpacked.oep_rva),
        (20, 0x1000),
        (24, 0x1000),
        (28, 0x40_0000),
        (32, 0x1000),
        (36, 0x200),
        (40, 1),
        (48, 0x000a_0003),
        (56, end.checked_add(0xfff)? & !0xfff),
        (60, RAW as u32),
        (68, 2),
        (72, 0x10_0000),
        (76, 0x1000),
        (80, 0x10_0000),
        (84, 0x1000),
        (92, 16),
    ] {
        set(opt + at, &u32::to_le_bytes(value));
    }
    set(section, b".clam01");
    for (at, value) in [
        (8, size as u32),
        (12, VA),
        (16, size as u32),
        (20, RAW as u32),
        (36, u32::MAX),
    ] {
        set(section + at, &u32::to_le_bytes(value));
    }

    let mut own: Vec<(usize, Vec<u8>)> = Vec::new();
    for (i, &(rva, bytes)) in unpacked.bound.iter().enumerate() {
        if rva < VA || rva.checked_add(4).is_none_or(|e| e > end) {
            continue;
        }
        if !in_a_table(unpacked, i) {
            continue;
        }
        let at = RAW + (rva - VA) as usize;
        match own.last_mut() {
            Some((from, run)) if *from + run.len() == at => run.extend_from_slice(&bytes),
            _ => own.push((at, bytes.to_vec())),
        }
    }
    // The section ends in the zeros that fill the file to its alignment, which
    // a reader of the headers counts as its raw data.
    let len = (RAW + size).next_multiple_of(RAW);
    Some(crate::Relaid {
        len,
        head,
        copies: vec![(RAW, VA as usize, size)],
        own,
        sections: std::iter::once(RAW..len).collect(),
    })
}

/// Whether bound slot `i` is one of an address table: another slot is beside
/// it, or, for a table of one, zeros are on both sides. A dword of the program
/// that happens to be the address of an export is neither.
#[cfg(feature = "pe-emu")]
fn in_a_table(unpacked: &x86::Unpacked, i: usize) -> bool {
    let bound = &unpacked.bound;
    let rva = bound[i].0;
    let beside =
        |other: Option<&(u32, [u8; 4])>, at: Option<u32>| other.is_some_and(|s| Some(s.0) == at);
    let zero = |at: usize| u32_le(&unpacked.data, at) == Some(0);
    beside(
        i.checked_sub(1).and_then(|p| bound.get(p)),
        rva.checked_sub(4),
    ) || beside(bound.get(i + 1), rva.checked_add(4))
        || (rva as usize >= 4 && zero(rva as usize - 4) && zero(rva as usize + 4))
}

/// Yoda's Crypter: the packed file's headers and raw layout without the last
/// section, which is the stub's (`yC`), with the entry point of the program and
/// no import directory. A section that holds the import tables is as the file
/// has it, every other as the stub left it.
#[cfg(feature = "pe-emu")]
fn yoda_crypter(pe: &Pe, unpacked: &x86::Unpacked) -> Option<crate::Relaid> {
    let (stub, kept) = pe.headers.sections.split_last()?;
    let in_stub = pe
        .entry_point
        .checked_sub(stub.virtual_address)
        .is_some_and(|at| at < stub.virtual_size.max(stub.raw_size));
    let optional = pe.headers.optional.as_ref()?;
    if !ieq(&stub.name, b"yC") || !in_stub || optional.magic != PE32 {
        return None;
    }
    let soh = optional.size_of_headers as usize;
    let mut head = pe.data.get(..soh)?.to_vec();
    let coff = u32_le(pe.data, field::DOS_E_LFANEW)? as usize;
    let opt = coff.checked_add(field::COFF_END)?;
    let dir = opt.checked_add(field::OPT32_DIRECTORIES + 8 * field::DIRECTORY_IMPORT)?;
    if dir.checked_add(8)? > soh {
        return None;
    }
    let count = u16::try_from(kept.len()).ok()?;
    head[coff + field::COFF_SECTIONS..][..2].copy_from_slice(&count.to_le_bytes());
    head[opt + field::OPT_ENTRY..][..4].copy_from_slice(&unpacked.oep_rva.to_le_bytes());
    head[opt + field::OPT_SIZE_OF_IMAGE..][..4]
        .copy_from_slice(&stub.virtual_address.to_le_bytes());
    head[dir..dir + 8].fill(0);

    let mut relaid = crate::Relaid {
        len: soh,
        head,
        copies: Vec::new(),
        own: Vec::new(),
        sections: Vec::new(),
    };
    for s in kept {
        let (at, size) = (s.raw_pointer as usize, s.raw_size as usize);
        if size == 0 {
            continue;
        }
        let end = at.checked_add(size)?;
        let raw = pe.data.get(at..end)?;
        relaid.len = relaid.len.max(end);
        let va = s.virtual_address;
        let span = s.virtual_size.max(s.raw_size);
        // Two bound slots side by side are an address table.
        let tables = unpacked
            .bound
            .windows(2)
            .any(|w| w[0].0.checked_add(4) == Some(w[1].0) && w[0].0 >= va && w[0].0 - va < span);
        if tables {
            relaid.own.push((at, raw.to_vec()));
            // Sections may overlap: no more copies than a file holds.
            if relaid.own.iter().map(|(_, b)| b.len()).sum::<usize>() > pe.data.len() {
                return None;
            }
        } else {
            relaid.copies.push((at, va as usize, size));
        }
        relaid.sections.push(at..end);
    }
    Some(relaid)
}

fn packer_name(p: Packer) -> &'static str {
    // The vendor's own capitalisation, and the single source of truth for it.
    // These strings reach the user twice (in the member name and, with
    // `--detect packed`, inside `Heuristics.Packed.<name>`), and a gateway
    // filtering on an exact string needs the name the vendor uses. Spelling them
    // once here means the scanner never has to re-derive a display name, so the
    // two can't drift apart and a packer added below is reportable immediately.
    match p {
        Packer::Nspack => "NsPack",
        Packer::Petite => "Petite",
        Packer::Fsg => "FSG",
        Packer::Aspack => "ASPack",
        Packer::Mew => "MEW",
        Packer::Upack => "Upack",
        Packer::WwPack => "WWPack32",
        Packer::PeSpin => "PESpin",
        Packer::Yoda => "Yoda",
        Packer::Mpress => "MPRESS",
        Packer::UpxStripped => super::UPX_NAME,
        Packer::VmProtect => "VMProtect",
        Packer::Themida => "Themida",
        Packer::Enigma => "Enigma",
    }
}

/// Output-validity gate: accept an unpacked buffer only if it reads back as a
/// plausible PE image (`MZ` + reachable `PE\0\0`): a dump whose headers the stub
/// overwrote is rejected here rather than handed to the matcher as data.
#[cfg(feature = "pe-emu")]
fn looks_like_pe(out: &[u8]) -> bool {
    if out.len() < 0x40 || &out[..2] != b"MZ" {
        return false;
    }
    let Some(e_lfanew) = u32_le(out, field::DOS_E_LFANEW) else {
        return false;
    };
    let Ok(e) = usize::try_from(e_lfanew) else {
        return false;
    };
    // The PE signature must be present, in bounds, and followed by a sane
    // section count, so a stray "MZ..." payload cannot pass.
    //
    // What is *not* required is that it sit past the DOS header. The loader
    // only needs `e_lfanew` to point somewhere in the file, and packers exploit
    // that: MEW, BeRoEXEPacker and WinUpack all put the PE header at offset
    // 0xc or 0x10, overlapping the DOS header they no longer need. Demanding
    // 0x40 here (a rule of thumb, not a rule) silently rejected every image
    // recovered from those three, turning a working unpack into an
    // `UNSCANNABLE` report.
    if e < 4 {
        return false;
    }
    Coff::read(&|off, len| slice_window(out, off, len), e)
        .is_some_and(|coff| (1..=LOADER_MAX_SECTIONS).contains(&usize::from(coff.section_count)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Format, Limits, extract};

    /// Build a minimal but structurally valid PE with the given section names
    /// and one section carrying `body` as raw data. Used both as the packed
    /// outer PE (to drive detection) and as the inner original PE (to be
    /// recovered and validated).
    pub(crate) fn build_pe(section_names: &[&[u8]], body: &[u8], body_section: usize) -> Vec<u8> {
        let num = section_names.len().max(1);
        let e_lfanew = 0x80usize;
        let opt_size = 0xE0usize; // PE32 optional header size
        let sec_table = e_lfanew + 24 + opt_size;
        let headers_end = sec_table + num * 40;
        let raw_align = |x: usize| (x + 0x1FF) & !0x1FF;
        let body_raw = raw_align(headers_end.max(0x200));
        let total = body_raw + raw_align(body.len().max(1));
        let mut d = vec![0u8; total];
        d[..2].copy_from_slice(b"MZ");
        d[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        d[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        let coff = e_lfanew + 4;
        d[coff..coff + 2].copy_from_slice(&0x14c_u16.to_le_bytes()); // i386
        d[coff + 2..coff + 4].copy_from_slice(&(num as u16).to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x10b_u16.to_le_bytes()); // PE32
        d[opt + 16..opt + 20].copy_from_slice(&0x1000_u32.to_le_bytes()); // entry RVA
        for i in 0..num {
            let s = sec_table + i * 40;
            let name = section_names.get(i).copied().unwrap_or(b".text");
            let n = name.len().min(8);
            d[s..s + n].copy_from_slice(&name[..n]);
            let (raw_ptr, raw_size, vsize) = if i == body_section {
                (body_raw as u32, body.len() as u32, body.len() as u32)
            } else {
                (body_raw as u32, 0u32, 0x1000u32)
            };
            d[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
            d[s + 12..s + 16].copy_from_slice(&((0x1000 * (i as u32 + 1)).to_le_bytes()));
            d[s + 16..s + 20].copy_from_slice(&raw_size.to_le_bytes());
            d[s + 20..s + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        }
        if body_raw + body.len() <= d.len() {
            d[body_raw..body_raw + body.len()].copy_from_slice(body);
        }
        d
    }

    #[test]
    fn identifies_packers_by_section_name() {
        for (name, want) in [
            (&b".nsp0"[..], Packer::Nspack),
            (&b".aspack"[..], Packer::Aspack),
            (&b".petite"[..], Packer::Petite),
            (&b"MEW"[..], Packer::Mew),
            (&b".WWP32"[..], Packer::WwPack),
            (&b".y0da"[..], Packer::Yoda),
            (&b".Upack"[..], Packer::Upack),
        ] {
            let pe_bytes = build_pe(&[name], b"payload", 0);
            let pe = Pe::parse(&pe_bytes).expect("parse");
            assert_eq!(identify(&pe), Some(want), "section {name:?}");
            assert!(is_pepack(&pe_bytes));
        }
    }

    /// Build a PE shaped like a packed one: an empty destination section that
    /// only exists in memory, then a writable section holding the stub and its
    /// payload, with the entry point in the latter. The two do not overlap
    /// (the destination ends where the stub section begins) because a stub that
    /// decompresses over its own code stops being a test of anything.
    fn packed_pe(stub: &[u8], payload: &[u8]) -> Vec<u8> {
        const DEST_RVA: u32 = 0x1000;
        const DEST_VSIZE: u32 = 0xd000;
        const STUB_RVA: u32 = 0xe000;
        const PAYLOAD_OFF: usize = 0x1000; // within the stub section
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
        d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&STUB_RVA.to_le_bytes()); // entry
        d[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 56..opt + 60].copy_from_slice(&0x2_0000u32.to_le_bytes()); // SizeOfImage
        d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        // Section 0: the destination, reserved in memory and empty on disk.
        let s0 = sec_table;
        d[s0..s0 + 5].copy_from_slice(b".text");
        d[s0 + 8..s0 + 12].copy_from_slice(&DEST_VSIZE.to_le_bytes());
        d[s0 + 12..s0 + 16].copy_from_slice(&DEST_RVA.to_le_bytes());
        d[s0 + 36..s0 + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
        // Section 1: stub + payload, writable, holding the entry point.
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

    #[test]
    fn an_unnamed_packer_is_emulated_and_its_payload_recovered() {
        // Nothing here names a packer: no marker section, no known stub. The
        // file is routed to the emulator by its *shape* (entry point in a
        // writable section, an empty section reserved to unfold into, no
        // imports), and the payload comes back from running the stub.
        const MARKER: &[u8] = b"EXAV_EMULATED_PAYLOAD_MARKER";
        let mut plain = Vec::new();
        while plain.len() < 0xc000 {
            plain.extend_from_slice(MARKER);
        }
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let len = cipher.len() as u32;

        // mov esi, 0x40f000 ; mov edi, 0x401000 ; mov ecx, len
        // lodsb ; xor al, 0x5a ; stosb ; loop -6 ; jmp 0x401000
        let mut stub: Vec<u8> = vec![0xbe];
        stub.extend_from_slice(&0x0040_f000u32.to_le_bytes());
        stub.push(0xbf);
        stub.extend_from_slice(&0x0040_1000u32.to_le_bytes());
        stub.push(0xb9);
        stub.extend_from_slice(&len.to_le_bytes());
        stub.extend_from_slice(&[0xac, 0x34, 0x5a, 0xaa, 0xe2, 0xfa]);
        let jmp_at = 0x0040_e000u32 + stub.len() as u32;
        let rel = 0x0040_1000u32.wrapping_sub(jmp_at + 5) as i32;
        stub.push(0xe9);
        stub.extend_from_slice(&rel.to_le_bytes());

        let file = packed_pe(&stub, &cipher);
        assert!(
            is_pepack(&file),
            "the shape alone must route the file to the unpacker"
        );

        let mut b = Budget::new(Limits {
            max_extracted_bytes: 1 << 30,
            max_buffer_bytes: 1 << 30,
            ..Default::default()
        });
        let entries = extract(Format::PePacked, &file, &mut b).unwrap();
        assert_eq!(entries.len(), 1, "one reconstructed image");
        let e = &entries[0];
        assert_eq!(e.name, "runtime-emulated", "named as an emulated unpack");
        assert!(
            e.data.windows(MARKER.len()).any(|w| w == MARKER),
            "the decrypted payload is in the dump"
        );
        assert!(
            !file.windows(MARKER.len()).any(|w| w == MARKER),
            "and it is not in the packed file, so only the emulation found it"
        );
    }

    #[test]
    fn a_virtualizer_is_reported_without_being_emulated() {
        // A virtualizer's stub is not run (see `extract_pepack`). The file is
        // reported, with no bytes invented.
        let outer = build_pe(&[b".vmp0", b".vmp1"], b"whatever", 0);
        let mut b = Budget::new(Limits::default());
        let entries = extract(Format::PePacked, &outer, &mut b).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].unsupported.is_some());
        assert!(entries[0].data.is_empty());
        // Nothing recovered is also what a stub that was run and gave up
        // looks like; the emulation counter tells the two apart.
        #[cfg(feature = "pe-emu")]
        assert_eq!(b.pe_emulation_steps, 0, "the stub was run");
    }

    /// A PE laid out as a dump is: no raw data, raw offsets equal to RVAs, a
    /// file alignment as coarse as the section alignment. Section `i` is at
    /// RVA `0x1000 * (i + 1)`.
    fn dump_layout(names: &[&[u8]], entry: u32) -> Vec<u8> {
        let mut d = build_pe(names, b"payload", 0);
        set32(&mut d, OPT + 16, entry);
        set32(&mut d, OPT + 32, 0x1000);
        set32(&mut d, OPT + 36, 0x1000);
        for i in 0..names.len() {
            let s = TABLE + i * 40;
            set32(&mut d, s + 16, 0);
            set32(&mut d, s + 20, 0x1000 * (i as u32 + 1));
        }
        d
    }

    /// A dump is not routed again, unless its entry point is still in a stub:
    /// a program packed twice, or one linked with page-aligned sections and
    /// packed.
    #[test]
    fn a_dump_is_routed_again_only_while_its_entry_is_in_a_stub() {
        // Done: the packer's section stays, the entry point is the program's.
        let done = dump_layout(&[b".text", b".aspack"], 0x1000);
        assert!(!is_pepack(&done), "a finished dump is not packed");
        // The inner layer's stub is still at the entry point.
        let nested = dump_layout(&[b".text", b".aspack"], 0x2000);
        assert!(is_pepack(&nested), "a dump still at a stub is packed");
        // No marker name: told by the entry point alone.
        assert!(is_pepack(&dump_layout(&[b".text", b"yC"], 0x2000)));
        assert!(!is_pepack(&dump_layout(&[b".text", b"yC"], 0x1000)));
        // A section a toolchain names is not a stub.
        assert!(!is_pepack(&dump_layout(&[b".text", b".data"], 0x2000)));
    }

    #[test]
    fn ordinary_pe_is_not_flagged() {
        let pe_bytes = build_pe(&[b".text", b".data"], b"nothing special", 0);
        assert!(
            !is_pepack(&pe_bytes),
            "clean PE must not be detected as packed"
        );
        let mut b = Budget::new(Limits::default());
        // And extraction yields no member (raw file scanned by the caller).
        let entries = extract(Format::PePacked, &pe_bytes, &mut b).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn non_pe_input_is_ignored() {
        let mut b = Budget::new(Limits::default());
        assert!(!is_pepack(b"\x7fELF not a PE"));
        assert!(
            extract(Format::PePacked, b"\x7fELF..", &mut b)
                .unwrap()
                .is_empty()
        );
    }

    /// A PE packed by a named packer whose stub XOR-decrypts a payload of
    /// `marker` repeated into the section it reserves, then jumps to it.
    #[cfg(feature = "pe-emu")]
    fn nspack_xor_pe(marker: &[u8]) -> Vec<u8> {
        let mut plain = Vec::new();
        while plain.len() < 0xc000 {
            plain.extend_from_slice(marker);
        }
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let mut stub: Vec<u8> = vec![0xbe];
        stub.extend_from_slice(&0x0040_f000u32.to_le_bytes());
        stub.push(0xbf);
        stub.extend_from_slice(&0x0040_1000u32.to_le_bytes());
        stub.push(0xb9);
        stub.extend_from_slice(&(cipher.len() as u32).to_le_bytes());
        stub.extend_from_slice(&[0xac, 0x34, 0x5a, 0xaa, 0xe2, 0xfa]);
        let jmp_at = 0x0040_e000u32 + stub.len() as u32;
        stub.push(0xe9);
        stub.extend_from_slice(&0x0040_1000u32.wrapping_sub(jmp_at + 5).to_le_bytes());

        let mut file = packed_pe(&stub, &cipher);
        let sec_table = 0x80 + 24 + 0xe0;
        file[sec_table..sec_table + 8].copy_from_slice(b".nsp0\0\0\0");
        file[sec_table + 40..sec_table + 48].copy_from_slice(b".nsp1\0\0\0");
        file
    }

    /// The archive after the image of a packed executable is read beside its
    /// unpacked image; one the sections hold by chance is not looked for in an
    /// image that was unpacked in full.
    #[cfg(all(feature = "pe-emu", feature = "sfx"))]
    #[test]
    fn a_packed_image_and_the_archive_after_it_are_both_read() {
        const MARKER: &[u8] = b"EXAV_NAMED_PACKER_MARKER";
        let mut file = nspack_xor_pe(MARKER);
        // A magic in the zero filler between the stub and its payload.
        let chance = 0x400 + 0x800;
        file[chance..chance + 4].copy_from_slice(b"PK\x03\x04");
        let overlay = crate::formats::sfx::tests::zip_entry(b"overlay::MALWARETEST::body");
        file.extend_from_slice(&overlay);
        let mut b = Budget::new(Limits::default());
        let entries = extract(Format::PePacked, &file, &mut b).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["NsPack-emulated", "sfx-payload"]);
        assert_eq!(entries[1].data, overlay);
    }

    /// Packed data that is not unpacked is searched for an archive whole, as
    /// any executable is, and its report stays: the image is unread.
    #[cfg(all(feature = "pe-emu", feature = "sfx"))]
    #[test]
    fn an_unpacked_image_is_searched_whole_for_an_archive() {
        let mut body = vec![0u8; 0x100];
        body.extend_from_slice(&crate::formats::sfx::tests::zip_entry(
            b"inside::MALWARETEST::body",
        ));
        let outer = build_pe(&[b".aspack", b".adata"], &body, 0);
        let mut b = Budget::new(Limits::default());
        let entries = extract(Format::PePacked, &outer, &mut b).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["ASPack-packed image", "sfx-payload"]);
        assert!(entries[0].unsupported.is_some(), "the image stays reported");
        assert!(entries[1].data.starts_with(b"PK\x03\x04"));
        assert!(entries[1].data.windows(8).any(|w| w == b"inside::"));
    }

    #[cfg(feature = "pe-emu")]
    #[test]
    fn a_named_packer_is_emulated_and_the_dump_carries_its_name() {
        // A named packer's stub runs like any other, and the member is named
        // after the packer the section names identify.
        const MARKER: &[u8] = b"EXAV_NAMED_PACKER_MARKER";
        let file = nspack_xor_pe(MARKER);
        assert!(is_pepack(&file));

        let mut b = Budget::new(Limits {
            max_extracted_bytes: 1 << 30,
            max_buffer_bytes: 1 << 30,
            ..Default::default()
        });
        let entries = extract(Format::PePacked, &file, &mut b).unwrap();
        assert_eq!(entries.len(), 1, "one reconstructed image");
        assert_eq!(entries[0].name, "NsPack-emulated");
        assert!(entries[0].data.windows(MARKER.len()).any(|w| w == MARKER));
    }

    #[test]
    fn a_detected_packer_that_does_not_unpack_is_reported_not_silently_dropped() {
        // An ASPack-named file whose stub unpacks nothing. Nothing may be *fabricated*
        // (the entry carries no data), but the file must not scan clean either:
        // the original image is present in the packed bytes and was not
        // examined, so it is surfaced as unsupported (→ UNSCANNABLE).
        //
        // The opposite contract (returning no entries) would let a packed
        // dropper report OK, which is how a differential run against clamd
        // surfaces a real miss on UPX- and MPRESS-packed samples.
        let outer = build_pe(&[b".aspack", b".adata"], b"whatever", 0);
        assert!(is_pepack(&outer));
        let mut b = Budget::new(Limits::default());
        let entries = extract(Format::PePacked, &outer, &mut b).unwrap();
        assert_eq!(entries.len(), 1, "the packed image must be surfaced");
        assert!(
            entries[0].unsupported.is_some(),
            "reported as unsupported, so the verdict is UNSCANNABLE"
        );
        assert!(
            entries[0].data.is_empty(),
            "no bytes are invented for a packer we cannot unfold"
        );
        // The same file shape as the virtualizer case, whose zero count of
        // steps means something only if this one is not zero.
        #[cfg(feature = "pe-emu")]
        assert!(b.pe_emulation_steps > 0, "the stub was not run");
    }

    #[test]
    fn upx_sections_without_a_packheader_are_reported() {
        // Stripping the PackHeader is a routine anti-unpack move: `is_upx` then
        // declines, so before this the file reached no unpacker at all and
        // scanned clean despite advertising UPX in its section names.
        let outer = build_pe(&[b"UPX0", b"UPX1"], b"packed-payload", 0);
        assert!(is_pepack(&outer), "UPX sections must be recognised here");
        let mut b = Budget::new(Limits::default());
        let entries = extract(Format::PePacked, &outer, &mut b).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].unsupported.is_some());
    }

    #[test]
    fn malformed_pe_does_not_panic() {
        for junk in [&b"MZ"[..], b"MZ\x00\x00", b"MZ\xff\xff\xff\xff garbage"] {
            let _ = is_pepack(junk);
            let mut b = Budget::new(Limits::default());
            let _ = extract(Format::PePacked, &junk, &mut b);
        }
    }

    #[test]
    fn extreme_e_lfanew_does_not_panic() {
        // Attacker sets e_lfanew = 0xFFFFFFFF: `e_lfanew + 4` in Pe::parse must
        // not overflow-panic on 32-bit targets; parse must reject cleanly.
        let mut d = vec![0u8; 0x40];
        d[..2].copy_from_slice(b"MZ");
        d[0x3C..0x40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(Pe::parse(&d).is_none());
        assert!(!is_pepack(&d));
        let mut b = Budget::new(Limits::default());
        let _ = extract(Format::PePacked, &d, &mut b);
    }

    #[cfg(feature = "pe-emu")]
    #[test]
    fn looks_like_pe_extreme_e_lfanew_does_not_panic() {
        // Dump whose e_lfanew is u32::MAX: the header offset must not
        // overflow-panic on 32-bit targets; the buffer is rejected.
        let mut out = vec![0u8; 0x40];
        out[..2].copy_from_slice(b"MZ");
        out[0x3C..0x40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(!looks_like_pe(&out));
    }

    /// Where `build_pe` puts the optional header and the section table.
    const OPT: usize = 0x80 + 24;
    const TABLE: usize = OPT + 0xe0;

    fn set32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// A PE with one section at RVA 0x1000, `vsize` long in memory, `raw`
    /// bytes in the file, holding an import table at its start and its
    /// thunks (three imports) `thunks` bytes into the section.
    fn pe_with_imports(vsize: u32, raw: usize, thunks: usize) -> Vec<u8> {
        let mut body = vec![0u8; raw];
        let rva = (0x1000 + thunks as u32).to_le_bytes();
        body[..4].copy_from_slice(&rva);
        // The library's name, 0x28 bytes into the section.
        body[12..16].copy_from_slice(&(0x1000u32 + 0x28).to_le_bytes());
        body[0x28..0x2e].copy_from_slice(b"K.DLL\0");
        body[16..20].copy_from_slice(&rva);
        for i in 0..3 {
            body[thunks + i * 4..thunks + 4 + i * 4].copy_from_slice(&1u32.to_le_bytes());
        }
        let mut d = build_pe(&[b".text"], &body, 0);
        set32(&mut d, TABLE + 8, vsize);
        set32(&mut d, OPT + 92, 16);
        set32(&mut d, OPT + 96 + 8, 0x1000);
        d
    }

    /// A PE whose import table has `n` descriptors, each of `K.DLL` and each
    /// with the same table of one function.
    fn pe_with_descriptors(n: usize) -> Vec<u8> {
        let (name, thunks) = (20 * (n + 1), 20 * (n + 1) + 8);
        let mut body = vec![0u8; thunks + 16];
        for i in 0..n {
            let d = 20 * i;
            let table = (0x1000 + thunks as u32).to_le_bytes();
            body[d..d + 4].copy_from_slice(&table);
            body[d + 12..d + 16].copy_from_slice(&(0x1000 + name as u32).to_le_bytes());
            body[d + 16..d + 20].copy_from_slice(&table);
        }
        body[name..name + 6].copy_from_slice(b"K.DLL\0");
        body[thunks..thunks + 4].copy_from_slice(&1u32.to_le_bytes());
        let mut d = build_pe(&[b".text"], &body, 0);
        set32(&mut d, OPT + 92, 16);
        set32(&mut d, OPT + 96 + 8, 0x1000);
        d
    }

    /// An RVA past the virtual size is read from the file while it is in
    /// the page of the virtual size and in the raw data: an entry point
    /// there is read, one past the page is not.
    #[test]
    fn an_rva_past_the_virtual_size_is_mapped_to_the_end_of_its_page() {
        let mut body = vec![0u8; 0x200];
        // `mov esi, imm32` at RVA 0x1010.
        body[0x10..0x15].copy_from_slice(&[0xbe, 1, 2, 3, 4]);
        let mut d = build_pe(&[b".text"], &body, 0);
        set32(&mut d, TABLE + 8, 0x10);
        set32(&mut d, OPT + 16, 0x1010);
        let pe = Pe::parse(&d).unwrap();
        assert_eq!(identify(&pe), Some(Packer::Fsg));

        // The raw data goes on past the page: not mapped there.
        let mut d = build_pe(&[b".text"], &[0u8; 0x2000], 0);
        set32(&mut d, TABLE + 8, 0x10);
        let pe = Pe::parse(&d).unwrap();
        assert!(pe.rva_to_off(0x1fff).is_some());
        assert!(pe.rva_to_off(0x2000).is_none());
    }

    /// An entry point in the rest of the page of its section is in the
    /// section.
    #[test]
    fn a_section_reaches_to_the_end_of_its_page() {
        let mut d = build_pe(&[b".text"], &[0u8; 0x200], 0);
        set32(&mut d, TABLE + 8, 0x10);
        set32(&mut d, OPT + 16, 0x1100);
        assert!(!looks_packed(&d));
        // Past the page, no section has it.
        set32(&mut d, OPT + 16, 0x2000);
        assert!(looks_packed(&d));
    }

    /// Delphi puts the entry point in `.itext`, not in the first section: a
    /// section a linker names is not where a stub lives.
    #[test]
    fn an_entry_point_in_a_named_section_after_the_first_is_not_a_packer() {
        let delphi = |second: &[u8]| {
            let mut d = build_pe(&[b".text", second, b".data"], &[0u8; 0x200], 1);
            set32(&mut d, OPT + 16, 0x2000);
            d
        };
        assert!(!looks_packed(&delphi(b".itext")));
        assert!(looks_packed(&delphi(b".xyz")));
    }

    fn imports(d: &[u8]) -> u32 {
        import_count(&Pe::parse(d).unwrap(), d)
    }

    /// The thunks of an import table are read while they are in the page of
    /// the virtual size of their section.
    #[test]
    fn imports_are_read_to_the_end_of_the_page_of_the_virtual_size() {
        assert_eq!(imports(&pe_with_imports(0x200, 0x200, 0x100)), 3);
        assert_eq!(imports(&pe_with_imports(0x20, 0x200, 0x100)), 3);
        assert_eq!(imports(&pe_with_imports(0x20, 0x2000, 0xf00)), 3);
        assert_eq!(imports(&pe_with_imports(0x20, 0x2000, 0x1100)), 0);
    }

    /// The loader maps the headers: an import table below the size of
    /// headers is read.
    #[test]
    fn an_import_table_in_the_headers_is_read() {
        let mut d = build_pe(&[b".text"], &[0u8; 0x100], 0);
        // The room between the section table, which ends at 0x1a0, and 0x200.
        set32(&mut d, 0x1a0, 0x1c8);
        set32(&mut d, 0x1a0 + 12, 0x1e8);
        set32(&mut d, 0x1a0 + 16, 0x1c8);
        for i in 0..3 {
            set32(&mut d, 0x1c8 + i * 4, 1);
        }
        d[0x1e8..0x1ee].copy_from_slice(b"K.DLL\0");
        set32(&mut d, OPT + 92, 16);
        set32(&mut d, OPT + 96 + 8, 0x1a0);
        assert_eq!(imports(&d), 0);
        set32(&mut d, OPT + 60, 0x200);
        assert_eq!(imports(&d), 3);
    }

    /// An RVA is read from the first section that maps it, which is not
    /// always the first that holds it.
    #[test]
    fn an_rva_is_read_from_the_first_section_that_maps_it() {
        // Two sections overlap: the first has no raw data, the second does.
        let mut body = vec![0u8; 0x100];
        body[..4].copy_from_slice(&0x1040u32.to_le_bytes());
        body[12..16].copy_from_slice(&0x1080u32.to_le_bytes());
        body[16..20].copy_from_slice(&0x1040u32.to_le_bytes());
        body[0x80..0x86].copy_from_slice(b"K.DLL\0");
        for i in 0..3 {
            body[0x40 + i * 4..0x44 + i * 4].copy_from_slice(&1u32.to_le_bytes());
        }
        let mut d = build_pe(&[b".a", b".b"], &body, 1);
        set32(&mut d, TABLE + 40 + 12, 0x1000);
        set32(&mut d, OPT + 92, 16);
        set32(&mut d, OPT + 96 + 8, 0x1000);
        assert_eq!(imports(&d), 3);
    }

    /// The data directories of a PE32+ are where PE32+ puts them.
    #[test]
    fn a_pe32_plus_has_its_directories_at_its_own_offset() {
        let mut d = pe_with_imports(0x200, 0x200, 0x100);
        set32(&mut d, OPT + 92, 0);
        set32(&mut d, OPT + 96 + 8, 0);
        d[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        set32(&mut d, OPT + 108, 16);
        set32(&mut d, OPT + 112 + 8, 0x1000);
        let pe = Pe::parse(&d).unwrap();
        assert_eq!(pe.import_rva, 0x1000);
        // The thunks are 8 bytes: the three dwords of 1 make two.
        assert_eq!(imports(&d), 2);
    }

    /// Every descriptor of the table is counted, to the cap of 64 functions:
    /// the count once stopped at 32 descriptors.
    #[test]
    fn imports_are_counted_past_the_thirty_second_descriptor() {
        assert_eq!(imports(&pe_with_descriptors(31)), 31);
        assert_eq!(imports(&pe_with_descriptors(40)), 40);
        assert_eq!(imports(&pe_with_descriptors(70)), 64);
    }

    /// A descriptor with no library name ends the table, and one whose name
    /// maps nowhere is not read: what the shared reader of the table does.
    #[test]
    fn a_descriptor_that_names_no_library_ends_the_table_or_is_not_counted() {
        // The section's data starts at 0x200 in the file, a descriptor is 20
        // bytes: the second one is changed.
        let second = 0x200 + 20;
        let mut d = pe_with_descriptors(3);
        assert_eq!(imports(&d), 3);
        set32(&mut d, second + 12, 0);
        assert_eq!(imports(&d), 1);
        let mut d = pe_with_descriptors(3);
        set32(&mut d, second + 12, 0x9000);
        assert_eq!(imports(&d), 2);
    }

    /// A field past the end of the optional header is not read from the
    /// bytes that follow it, which are the section table.
    #[test]
    fn the_optional_header_ends_where_it_says() {
        let mut d = pe_with_imports(0x200, 0x200, 0x100);
        // 0x60 bytes: the directory count is the last field inside.
        d[OPT - 24 + 4 + 16..OPT - 24 + 4 + 18].copy_from_slice(&0x60u16.to_le_bytes());
        d.copy_within(TABLE..TABLE + 40, OPT + 0x60);
        let pe = Pe::parse(&d).unwrap();
        assert_eq!(pe.import_rva, 0);
    }

    #[test]
    fn extreme_section_offsets_do_not_panic() {
        // A section with raw_ptr/raw_size = u32::MAX exercises the u32+u32
        // offset arithmetic in rva_to_off and the FSG stub check; must not
        // overflow-panic on 32-bit targets.
        let mut d = build_pe(&[b".text"], b"x", 0);
        let sec_table = 0x80usize + 24 + 0xE0; // mirrors build_pe layout
        let s = sec_table;
        d[s + 16..s + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // raw_size
        d[s + 20..s + 24].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // raw_ptr
        let _ = is_pepack(&d);
        let mut b = Budget::new(Limits::default());
        let _ = extract(Format::PePacked, &d, &mut b);
    }

    fn set_u32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[cfg(feature = "pe-emu")]
    fn unpacked(len: usize, oep_rva: u32, bound: Vec<(u32, [u8; 4])>) -> x86::Unpacked {
        x86::Unpacked {
            data: (0..len).map(|i| (i % 251) as u8).collect(),
            oep_rva,
            reached_oep: true,
            bound,
        }
    }

    const BUILT_OPT: usize = 0x80 + 24;
    const BUILT_SECTIONS: usize = BUILT_OPT + 0xe0;

    /// MEW and Upack: the header block clamscan writes (the bytes of one of its
    /// files), one section, and the bytes of the file where the stub bound.
    #[cfg(feature = "pe-emu")]
    #[test]
    fn a_one_section_program_is_laid_out_as_clamscan_writes_it() {
        let header = "504500004c010100434c414d0000000000000000e000838f0b01000000100000\
                      0010000000000000024000000010000000100000000040000010000000020000\
                      010000000000000003000a000000000000400200000200000000000002000000\
                      0000100000100000000010000010000000000000100000000000000000000000\
                      0000000000000000000000000000000000000000000000000000000000000000\
                      0000000000000000000000000000000000000000000000000000000000000000\
                      0000000000000000000000000000000000000000000000000000000000000000\
                      0000000000000000000000000000000000000000000000002e636c616d303100\
                      00300200001000000030020000020000000000000000000000000000ffffffff";
        let header: Vec<u8> = (0..header.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&header[i..i + 2], 16).unwrap())
            .collect();

        let mut packed = build_pe(&[b"MEW", b"x"], b"payload", 1);
        set_u32(&mut packed, BUILT_SECTIONS + 8, 0x23000);
        let bound = vec![
            (0x1010, [0; 4]),
            (0x1014, [1, 2, 3, 4]),
            // Alone among code: a dword that looks like a slot and is none.
            (0x1100, [5; 4]),
            (0x30000, [9; 4]),
        ];
        let program = unpacked(0x25000, 0x4002, bound);
        let relaid = relaid(&packed, &program).expect("laid out");
        let file = relaid.build(&program.data);

        assert_eq!(file.len(), 0x23200);
        assert!(relaid.sections.iter().eq([&(0x200..0x23200)]));
        assert_eq!(&file[..208], &crate::relaid::clamav_dos_stub().unwrap());
        assert_eq!(&file[208..208 + header.len()], &header[..]);
        assert!(file[208 + header.len()..0x200].iter().all(|&b| b == 0));
        let mut section = program.data[0x1000..0x24000].to_vec();
        section[0x10..0x14].fill(0);
        section[0x14..0x18].copy_from_slice(&[1, 2, 3, 4]);
        assert!(file[0x200..] == section[..]);

        // A Upack file, told from its DOS header, says where its program ends.
        let mut packed = build_pe(&[b"a", b"b"], b"payload", 1);
        packed[2..14].copy_from_slice(b"KERNEL32.DLL");
        set_u32(&mut packed, BUILT_OPT + 28, 0x40_0000);
        set_u32(&mut packed, 0x1c0, 0x40_1000 + 0x765);
        let program = unpacked(0x3000, 0x1002, Vec::new());
        let relaid = super::relaid(&packed, &program).expect("laid out");
        assert!(relaid.sections.iter().eq([&(0x200..0xa00)]));
        assert_eq!(relaid.len, 0xa00);
        // Not a program the run never reached.
        let early = x86::Unpacked {
            reached_oep: false,
            ..program
        };
        assert!(super::relaid(&packed, &early).is_none());
    }

    /// Yoda's Crypter: the headers and raw layout of the packed file without
    /// the stub's section, the import tables' section as the file has it.
    #[cfg(feature = "pe-emu")]
    #[test]
    fn yodas_crypter_keeps_the_packed_layout() {
        let mut packed = build_pe(&[b".text", b".rdata", b"yC"], b"", 0);
        packed.resize(0xa00, 0);
        set_u32(&mut packed, BUILT_OPT + 16, 0x3000);
        set_u32(&mut packed, BUILT_OPT + 56, 0x4000);
        set_u32(&mut packed, BUILT_OPT + 60, 0x400);
        set_u32(&mut packed, BUILT_OPT + 92, 16);
        set_u32(&mut packed, BUILT_OPT + 104, 0x3000);
        set_u32(&mut packed, BUILT_OPT + 108, 0x8c);
        for (i, at) in [0x400, 0x600, 0x800].into_iter().enumerate() {
            set_u32(&mut packed, BUILT_SECTIONS + 40 * i + 16, 0x200);
            set_u32(&mut packed, BUILT_SECTIONS + 40 * i + 20, at);
            packed[at as usize..at as usize + 0x200].fill(0xc0 + i as u8);
        }
        // Two slots side by side are a table; one alone, in `.text`, is not.
        let bound = vec![(0x1100, [0; 4]), (0x2010, [0; 4]), (0x2014, [0; 4])];
        let program = unpacked(0x4000, 0x1234, bound);
        let relaid = relaid(&packed, &program).expect("laid out");
        let file = relaid.build(&program.data);

        assert_eq!(relaid.sections, [0x400..0x600, 0x600..0x800]);
        assert_eq!(file.len(), 0x800);
        let mut head = packed[..0x400].to_vec();
        head[0x80 + 6] = 2;
        set_u32(&mut head, BUILT_OPT + 16, 0x1234);
        set_u32(&mut head, BUILT_OPT + 56, 0x3000);
        set_u32(&mut head, BUILT_OPT + 104, 0);
        set_u32(&mut head, BUILT_OPT + 108, 0);
        assert!(file[..0x400] == head[..]);
        assert!(file[0x400..0x600] == program.data[0x1000..0x1200]);
        assert!(file[0x600..] == packed[0x600..0x800]);
    }
}
