//! Self-extracting archive (SFX) carver.
//!
//! Droppers commonly ship as an ordinary PE or ELF executable stub with a real
//! archive appended after the program image (or embedded within it). The stub
//! unpacks itself at runtime; a scanner must find and unpack that archive
//! statically. The first archive magic past the stub's header is looked for in
//! the executable's start, else in the bytes after its image, else in its
//! `CABINET` resource ([`payload_at`]),
//! and the slice from that magic to EOF is emitted as a single member, so the
//! engine re-dispatches it to the matching extractor (7z, RAR, ZIP, CAB, ARJ).
//! This complements exav's existing embedded-PE carving.
//!
//! Detection is intentionally conservative (see [`looks_like_sfx`]): we only
//! claim an SFX when the input *starts* with an executable magic (`MZ`/`ELF`)
//! **and** an archive magic appears well past the header. A bare archive
//! (archive magic at offset 0) is left to normal format detection.
//!
//! The carve is a single `[off..]` slice, so hostile input can neither panic
//! nor blow the budget.

use crate::bytes::vint;
use crate::*;

/// Archive magics we look for embedded in an executable stub, each paired with a
/// short label for diagnostics and the check of the header the magic starts.
/// The 2-byte ARJ magic is the loosest and can false-positive inside a stub,
/// so we always take the *earliest* match across all signatures and emit only
/// that one (bounded work, one member).
type Check = fn(&[u8], usize) -> bool;
const SIGS: &[(&[u8], &str, Check)] = &[
    (b"7z\xBC\xAF\x27\x1C", "7z", plausible_7z_header),
    (b"Rar!\x1a\x07", "rar", plausible_rar_header),
    (b"PK\x03\x04", "zip", plausible_zip_header),
    (b"MSCF", "cab", plausible_cab_header),
    (b"ITSF", "chm", plausible_chm_header),
    (&[0x60, 0xEA], "arj", plausible_arj_header),
];

/// Minimum offset an embedded archive magic must sit at for the input to be
/// treated as an SFX. Anything within the first 64 bytes is far more likely a
/// coincidental byte pattern in the executable header than a real payload.
const MIN_SFX_OFFSET: usize = 64;

/// True when `data` begins with a PE (`MZ`) or ELF (`\x7fELF`) executable magic.
fn starts_with_exe(data: &[u8]) -> bool {
    data.starts_with(b"MZ") || data.starts_with(b"\x7fELF")
}

/// Does a plausible ARJ main header start here?
///
/// `60 EA` is two bytes, so across a megabyte of executable it turns up by
/// chance roughly once, and a false hit is not harmless: the carve hands the
/// ARJ extractor a fragment of the stub, extraction fails, and an ordinary file
/// is reported `UNSCANNABLE`. A .NET assembly did exactly that.
///
/// The three fields after the magic settle it. The basic header size is bounded
/// by the format at 2600 bytes, the first header is at least the 30 bytes of
/// fixed fields and cannot exceed the header holding it, and the host OS is one
/// of a dozen defined values.
///
/// Those three fields still pass for some chance hits, and a few megabytes of
/// compressed data hold enough of them. The header settles it: its bytes (the
/// `basic_size` after the size field) are followed by their CRC-32.
fn plausible_arj_header(data: &[u8], off: usize) -> bool {
    let Some(h) = crate::bytes::at(data, off, 11) else {
        return false;
    };
    let basic_size = u16::from_le_bytes([h[2], h[3]]) as usize;
    let first_size = h[4] as usize;
    // After the archiver version (5) and the minimum version to extract (6);
    // byte 8 is the flags.
    let host_os = h[7];
    if !((30..=2600).contains(&basic_size)
        && first_size >= 30
        && first_size <= basic_size
        && host_os <= 11)
    {
        return false;
    }
    let Some(header) = crate::bytes::at(data, off + 4, basic_size + 4) else {
        return false;
    };
    let (bytes, crc) = header.split_at(basic_size);
    crc32fast::hash(bytes) == u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]])
}

/// Does a 7z start header begin here? Its CRC-32 over the 20 bytes after it
/// must match: 7-Zip checks it, and the six-byte magic also turns up in the
/// code of tools that handle 7z, where a carve reads a header that is not one.
fn plausible_7z_header(data: &[u8], off: usize) -> bool {
    let Some(h) = crate::bytes::at(data, off, 32) else {
        return false;
    };
    crc32fast::hash(&h[12..32]) == u32::from_le_bytes([h[8], h[9], h[10], h[11]])
}

/// Does a cabinet header start here? `MSCF` is in the data of programs that
/// handle cabinets and in the names of C++ types. What the header says is
/// checked as `is_cab_magic` does for a cabinet whose reserved field is not
/// zero: version 1.3, a size, and the offset of the first file entry inside it.
fn plausible_cab_header(data: &[u8], off: usize) -> bool {
    let Some(h) = crate::bytes::at(data, off, 26) else {
        return false;
    };
    let u32_at = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    let (size, files) = (u32_at(8), u32_at(16));
    h[24..26] == [3, 1] && size >= 36 && (36..=size).contains(&files)
}

/// Does a CHM header begin here? `ITSF` is in the code of programs that handle
/// help files. The header is version 2 or 3 with the length that version has,
/// the GUID of the format, and the section table, whose second section is the
/// directory: it starts with `ITSP`, version 1, and its own length.
fn plausible_chm_header(data: &[u8], off: usize) -> bool {
    const GUID: [u8; 16] = [
        0x10, 0xFD, 0x01, 0x7C, 0xAA, 0x7B, 0xD0, 0x11, 0x9E, 0x0C, 0x00, 0xA0, 0xC9, 0x22, 0xE6,
        0xEC,
    ];
    let Some(h) = crate::bytes::at(data, off, 0x60) else {
        return false;
    };
    let u32_at = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    let header = match u32_at(4) {
        2 => 0x58,
        3 => 0x60,
        _ => return false,
    };
    if u32_at(8) != header || h[0x18..0x28] != GUID {
        return false;
    }
    // Where the directory is, from the start of the file.
    let directory = u64::from_le_bytes([
        h[0x48], h[0x49], h[0x4a], h[0x4b], h[0x4c], h[0x4d], h[0x4e], h[0x4f],
    ]);
    let Some(itsp) = usize::try_from(directory)
        .ok()
        .and_then(|d| off.checked_add(d))
        .and_then(|at| crate::bytes::at(data, at, 12))
    else {
        return false;
    };
    itsp.starts_with(b"ITSP")
        && itsp[4..8] == 1u32.to_le_bytes()
        && itsp[8..12] == 0x54u32.to_le_bytes()
}

/// Bits of the general purpose flags of a ZIP entry that the format leaves
/// unused or reserved (7 to 10, 12, 14 and 15).
const ZIP_RESERVED_FLAGS: u16 = 0xD780;

/// The compression methods a ZIP entry names: those PKWARE's specification
/// lists (93 and up are Zstandard, xz, PPMd and the like) and WinZip's AES
/// (99).
const ZIP_METHODS: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 18, 19, 20, 93, 94, 95, 96, 97, 98, 99,
];

/// Does a ZIP local file header begin here? `PK\x03\x04` is four bytes and is
/// in the data of programs that handle ZIP files, and the header has no
/// checksum, so its fields are held to what writers produce: the version, the
/// flags and the method are defined values, the time and date are a time and
/// a date, the name has no control character, the extra fields fit, and when
/// the sizes are in the header, what follows the entry's data is another ZIP
/// record. A window that ends before that record is not held against it.
fn plausible_zip_header(data: &[u8], off: usize) -> bool {
    let Some(h) = crate::bytes::at(data, off, 30) else {
        return false;
    };
    let u16_at = |o: usize| u16::from_le_bytes([h[o], h[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    let (version, flags, method) = (u16_at(4), u16_at(6), u16_at(8));
    if version > 99 || flags & ZIP_RESERVED_FLAGS != 0 || !ZIP_METHODS.contains(&method) {
        return false;
    }
    let (time, date) = (u16_at(10), u16_at(12));
    let (month, day) = ((date >> 5) & 15, date & 31);
    let date_ok = date == 0 || ((1..=12).contains(&month) && (1..=31).contains(&day));
    if !date_ok || time >> 11 > 23 || (time >> 5) & 63 > 59 || time & 31 > 29 {
        return false;
    }
    let (compressed, size) = (u32_at(18), u32_at(22));
    let (name_len, extra_len) = (usize::from(u16_at(26)), usize::from(u16_at(28)));
    let Some(var) = crate::bytes::at(data, off + 30, name_len + extra_len) else {
        return false;
    };
    let (name, mut extra) = var.split_at(name_len);
    if name.is_empty() || name.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return false;
    }
    while !extra.is_empty() {
        let Some(&[_, _, a, b]) = extra.get(..4) else {
            return false;
        };
        let Some(rest) = extra.get(4 + usize::from(u16::from_le_bytes([a, b]))..) else {
            return false;
        };
        extra = rest;
    }
    // Sizes in the header: not with a data descriptor, not a ZIP64 entry.
    if flags & 8 != 0 || compressed == u32::MAX {
        return true;
    }
    if method == 0 && flags & 1 == 0 && compressed != size {
        return false;
    }
    let after = (off + 30 + name_len + extra_len).saturating_add(compressed as usize);
    match crate::bytes::at(data, after, 4) {
        Some(next) => matches!(
            next,
            b"PK\x03\x04"
                | b"PK\x01\x02"
                | b"PK\x05\x06"
                | b"PK\x06\x06"
                | b"PK\x06\x08"
                | b"PK\x05\x05"
        ),
        None => true,
    }
}

/// The longest first header of a RAR 5 archive whose checksum is compared, the
/// longest a RAR 4 one can be. A longer one counts as an archive without it,
/// for the RAR reader to open or report: a file full of markers would otherwise
/// have up to [`super::RAR5_MAX_HEADER`] bytes read for each.
const RAR5_CHECKED_HEADER: usize = 1 << 16;

/// Does a RAR archive header begin here, after the marker the match is? Both
/// formats checksum their main header: RAR 5's is a CRC-32 over the size and
/// the header, RAR 4's the low half of a CRC-32 over the header after its own
/// CRC field. The marker is in the data of programs that handle RAR files.
fn plausible_rar_header(data: &[u8], off: usize) -> bool {
    match data.get(off + 6) {
        // RAR 4: the 7-byte marker, then a main header of 13 bytes or more.
        Some(0) => {
            let Some(h) = crate::bytes::at(data, off + 7, 13) else {
                return false;
            };
            let size = usize::from(u16::from_le_bytes([h[5], h[6]]));
            if h[2] != 0x73 || size < 13 {
                return false;
            }
            let Some(header) = crate::bytes::at(data, off + 7, size) else {
                return false;
            };
            u32::from(u16::from_le_bytes([h[0], h[1]])) == crc32fast::hash(&header[2..]) & 0xFFFF
        }
        // RAR 5: the 8-byte marker, the CRC-32, the header size and the header,
        // which is of type 1 (main) or 4 (the encryption header of an archive
        // whose headers are encrypted).
        Some(1) if data.get(off + 7) == Some(&0) => {
            let start = off + 8;
            let Some(crc) = crate::bytes::at(data, start, 4) else {
                return false;
            };
            let Some((size, n)) = vint(data, start + 4) else {
                return false;
            };
            let Some(len) = usize::try_from(size)
                .ok()
                .filter(|&s| s as u64 <= super::RAR5_MAX_HEADER)
            else {
                return false;
            };
            let Some(header) = crate::bytes::at(data, start + 4, n + len) else {
                return false;
            };
            vint(header, n).is_some_and(|(kind, _)| matches!(kind, 1 | 4))
                && (len > RAR5_CHECKED_HEADER
                    || crc32fast::hash(header)
                        == u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]]))
        }
        _ => false,
    }
}

/// Locate the *earliest* embedded archive magic strictly past offset 0. Returns
/// `(offset, label)` or `None`. Searching from offset 1 skips the container's
/// own magic so a bare archive isn't reported as its own SFX payload.
fn find_embedded_archive(data: &[u8]) -> Option<(usize, &'static str)> {
    find_archive_from(data, 1)
}

/// [`find_embedded_archive`] over the offsets from `from` on.
fn find_archive_from(data: &[u8], from: usize) -> Option<(usize, &'static str)> {
    let hay = data.get(from..)?;
    let mut best: Option<(usize, &'static str)> = None;
    for &(sig, name, plausible) in SIGS {
        // A format's matches are walked until one carries a header that checks
        // out: ARJ's magic is weak enough that the first hit is often noise,
        // and the others are in the code of tools that handle the format.
        let found = memchr::memmem::find_iter(hay, sig)
            .map(|rel| rel + from)
            .find(|&off| plausible(data, off));
        if let Some(off) = found
            && best.is_none_or(|(b, _)| off < b)
        {
            best = Some((off, name));
        }
    }
    best
}

/// The most compound file headers opened in search of the one that holds an
/// archive: a bound on the work a file full of headers asks for.
#[cfg(feature = "ole")]
const COMPOUND_TRIES: usize = 4;

/// The bytes of `[base, base + len)` of what `window` reads, as a source.
#[cfg(feature = "ole")]
struct Windowed<'a, 'w> {
    window: &'a exav_pe_emu::pe::Window<'w>,
    base: usize,
    len: usize,
}

#[cfg(feature = "ole")]
impl crate::source::ByteSource for Windowed<'_, '_> {
    fn len(&self) -> usize {
        self.len
    }

    fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
        let off = off.min(self.len);
        (self.window)(self.base + off, len.min(self.len - off))
    }

    fn identity(&self) -> (usize, usize) {
        (std::ptr::from_ref(self) as usize, self.len)
    }
}

/// The compound file (an MSI, say) one of whose streams starts with the
/// archive at `at`, as where it starts and ends. The bytes from `at` on are
/// then not the archive: a stream's sectors need not follow each other. Its
/// header is looked for before `at` in `start`, which is already read, and at
/// the end of the executable's image when that is past `start`, the outermost
/// first.
#[cfg(feature = "ole")]
fn compound_around(
    start: &[u8],
    window: &exav_pe_emu::pe::Window,
    len: usize,
    at: usize,
) -> Option<(usize, usize)> {
    use super::cfb::{Compound, SIGNATURE};
    let before = &start[..at.min(start.len())];
    let appended = (at > start.len())
        .then(|| {
            crate::pe_image_end(window)
                .or_else(|| crate::elf::image_end(window, len, crate::DETECT_HEAD))
        })
        .flatten()
        .filter(|&end| end >= before.len() && end < at && window(end, 8)[..] == SIGNATURE);
    memchr::memmem::find_iter(before, &SIGNATURE)
        .chain(appended)
        .filter(|&off| {
            let sector = match window(off.saturating_add(30), 2)[..] {
                [9, 0] => 512,
                [12, 0] => 4096,
                _ => return false,
            };
            let distance = at - off;
            distance >= sector && distance.is_multiple_of(sector)
        })
        .take(COMPOUND_TRIES)
        .find_map(|off| {
            let src = Windowed {
                window,
                base: off,
                len: len - off,
            };
            let doc = Compound::open_source(&src, crate::DETECT_HEAD as u64)?;
            doc.stream_starts_at(at - off)
                .then(|| (off, off + doc.extent()))
        })
}

#[cfg(not(feature = "ole"))]
fn compound_around(
    _start: &[u8],
    _window: &exav_pe_emu::pe::Window,
    _len: usize,
    _at: usize,
) -> Option<(usize, usize)> {
    None
}

/// What holds the archive found at `at`, as `[start, end)`: the compound file
/// around it ([`compound_around`]), else the bytes from it on.
fn holder(start: &[u8], window: &exav_pe_emu::pe::Window, len: usize, at: usize) -> (usize, usize) {
    compound_around(start, window, len, at).unwrap_or((at, len))
}

/// Where a self-extractor's payload is, as `[start, end)` of an object of
/// `len` bytes whose first [`crate::DETECT_HEAD`] bytes are `start`: the first
/// archive magic past the stub's header in that start, else in the bytes after
/// the executable's image, which `window` reads, else the cabinet in the
/// `CABINET` resource of a PE; or the compound file that holds it
/// ([`holder`]). Detection and the reader find it so, and nowhere else.
///
/// A PE with a UPX header is searched after its image only: its sections hold
/// compressed data, where the short magics turn up by chance, and the file is
/// UPX's to read. So is a packed executable, which the typer sends to the
/// reader of its packer ([`emit_payload`] surfaces its archive).
pub(crate) fn payload_at(
    start: &[u8],
    window: &exav_pe_emu::pe::Window,
    len: usize,
) -> Option<(usize, usize)> {
    let off = if start.starts_with(b"MZ") && crate::is_upx_start(start, len) {
        overlay_in(window, len, 0)?
    } else {
        archive_in(start, window, len)?
    };
    (off > MIN_SFX_OFFSET).then(|| holder(start, window, len, off))
}

/// The first archive magic in the bytes after the executable's image (the end
/// of a PE's last section, or of an ELF's last segment or section), which
/// `window` reads, when `searched` bytes of its start were searched already.
fn overlay_in(window: &exav_pe_emu::pe::Window, len: usize, searched: usize) -> Option<usize> {
    let (end, after) = crate::after_image(window, len, searched)
        .or_else(|| crate::elf::after_image(window, len, searched))?;
    Some(end + find_archive_from(&after, 0)?.0)
}

/// [`payload_at`] for an executable that is not UPX-packed: the first archive
/// magic in the start, else in the bytes after the image, else the cabinet in
/// the `CABINET` resource, which is where IExpress keeps its payload.
fn archive_in(start: &[u8], window: &exav_pe_emu::pe::Window, len: usize) -> Option<usize> {
    // First: what the filesystem holds has archive magics of its own.
    if let Some(at) = squashfs_after_elf(start, window, len) {
        return Some(at);
    }
    match find_embedded_archive(start) {
        Some((off, _)) => Some(off),
        None => overlay_in(window, len, start.len()).or_else(|| cabinet_resource(window)),
    }
}

/// Where the SquashFS image starts that an ELF program carries right after its
/// image, as an AppImage of type 2 does.
#[cfg_attr(not(feature = "squashfs"), allow(unused_variables))]
fn squashfs_after_elf(start: &[u8], window: &exav_pe_emu::pe::Window, len: usize) -> Option<usize> {
    #[cfg(feature = "squashfs")]
    {
        if !start.starts_with(b"\x7fELF") {
            return None;
        }
        [
            crate::elf::image_end(window, len, crate::DETECT_HEAD),
            crate::elf::sections_end(window, len),
        ]
        .into_iter()
        .flatten()
        .find(|&end| end < len && super::squashfs::is_squashfs(&window(end, 96)))
    }
    #[cfg(not(feature = "squashfs"))]
    {
        None
    }
}

/// Where the `CABINET` resource (RCDATA) of the executable `window` reads
/// holds a cabinet: its data starts with one.
fn cabinet_resource(window: &exav_pe_emu::pe::Window) -> Option<usize> {
    crate::pe_resource::named_resource_offsets(window, crate::pe_resource::RT_RCDATA, "CABINET")?
        .into_iter()
        .find(|&at| window(at, 4).starts_with(b"MSCF") && plausible_cab_header(&window(at, 26), 0))
}

/// Surface the archive of a packed executable `src` as the member
/// `sfx-payload`, for the reader of its packer, streamed from where it lies as
/// [`walk`] does.
///
/// The typer gives a packed executable to that reader and not to [`walk`], so
/// that its image is unpacked or reported, and the reader calls this for what
/// the self-extractor reader would have found. Only the bytes after the image
/// are searched when the image was read in full: its sections hold what the
/// packer made of them, where the short magics turn up by chance. When
/// `unread` (the image was not unpacked, or not all of it) the whole file is
/// searched, as for any executable.
#[cfg(any(feature = "upx", feature = "pepack"))]
pub(crate) fn emit_payload(
    src: &dyn crate::source::ByteSource,
    unread: bool,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let len = src.len();
    if !starts_with_exe(&src.window(0, 4)) {
        return Ok(None);
    }
    let window = |o: usize, n: usize| src.window(o, n);
    let start = src.window(0, len.min(crate::DETECT_HEAD));
    let found = if unread {
        archive_in(&start, &window, len)
    } else {
        overlay_in(&window, len, 0)
    };
    let Some(off) = found.filter(|&off| off > MIN_SFX_OFFSET) else {
        return Ok(None);
    };
    let (off, end) = holder(&start, &window, len, off);
    crate::stream::stream_stored_ranges(
        src,
        budget,
        visit,
        crate::stream::Region::list(vec![(
            "sfx-payload".to_string(),
            off as u64,
            (end - off) as u64,
        )]),
    )
}

/// True when the object looks like a self-extracting archive: an executable
/// stub with an archive past its header ([`payload_at`]).
pub(crate) fn looks_like_sfx(p: &crate::Probe) -> bool {
    starts_with_exe(p.head)
        && payload_at(p.searched_start(), &|o, n| p.window(o, n), p.len).is_some()
}

/// Walk a self-extractor: its appended archive, streamed from where it lies,
/// so a self-extracting installer with a multi-gigabyte payload is scanned
/// without buffering it.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    crate::stream::stream_stored_ranges(
        src,
        budget,
        visit,
        crate::stream::Region::list(regions(src)),
    )
}

/// The payload `[off, end)` of the self-extractor `src`, where [`payload_at`]
/// finds it, as detection does.
fn regions(src: &dyn crate::source::ByteSource) -> Vec<(String, u64, u64)> {
    match payload(src) {
        Some((off, end)) => vec![("sfx-payload".to_string(), off as u64, (end - off) as u64)],
        None => Vec::new(),
    }
}

fn payload(src: &dyn crate::source::ByteSource) -> Option<(usize, usize)> {
    let len = src.len();
    let start = src.window(0, len.min(crate::DETECT_HEAD));
    payload_at(&start, &|o, n| src.window(o, n), len)
}

/// The length of the stub of the self-extractor `src`: where its payload starts.
pub(crate) fn stub_len(src: &dyn crate::source::ByteSource) -> Option<usize> {
    payload(src).map(|(off, _)| off)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn looks_like_sfx(data: &[u8]) -> bool {
        super::looks_like_sfx(&crate::Probe::whole(data))
    }

    /// An `MZ` stub of zero filler up to `payload_at`, then `payload`.
    fn mz_stub(payload: &[u8], payload_at: usize) -> Vec<u8> {
        let mut out = vec![b'M', b'Z'];
        out.resize(payload_at, 0);
        out.extend_from_slice(payload);
        out
    }

    /// A cabinet holding `body`, stored.
    #[cfg(all(feature = "ole", feature = "cab"))]
    fn stored_cab(body: &[u8]) -> Vec<u8> {
        let mut builder = ::cab::CabinetBuilder::new();
        builder
            .add_folder(::cab::CompressionType::None)
            .add_file("a.bin");
        let mut writer = builder.build(std::io::Cursor::new(Vec::new())).unwrap();
        while let Some(mut file) = writer.next_file().unwrap() {
            std::io::Write::write_all(&mut file, body).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    /// The cabinet of an MSI is read through the MSI: a stream's sectors need
    /// not follow each other in the file. What lies after the compound file is
    /// no part of the payload.
    #[cfg(all(feature = "ole", feature = "cab"))]
    #[test]
    fn a_cabinet_in_a_compound_file_is_read_through_it() {
        use crate::{Budget, Format, Limits, extract};
        let body: Vec<u8> = (0..8000u32).map(|i| (i % 251) as u8).collect();
        let cab = stored_cab(&body);
        let contiguous = crate::formats::cfb::build(&[("c", &cab)]);
        // Sectors 1 and 2 of the stream change places, and the FAT follows.
        let mut fragmented = contiguous.clone();
        let (one, two) = fragmented[1024..2048].split_at_mut(512);
        one.swap_with_slice(two);
        let fat = (u32::from_le_bytes(contiguous[76..80].try_into().unwrap()) as usize + 1) * 512;
        for (entry, next) in [(0, 2u32), (2, 1), (1, 3)] {
            fragmented[fat + 4 * entry..][..4].copy_from_slice(&next.to_le_bytes());
        }
        for compound in [contiguous, fragmented] {
            let file = mz_stub(&[&compound[..], b"after it"].concat(), 1024);
            assert_eq!(crate::detect(&file), Some(Format::Sfx));
            assert_eq!(super::stub_len(&file), Some(1024));
            let mut budget = Budget::new(Limits::default());
            let got = extract(Format::Sfx, &file, &mut budget).unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data, compound);
            let streams = extract(Format::Ole, &got[0].data, &mut budget).unwrap();
            let stream = streams.iter().find(|s| s.data == cab).expect("the stream");
            let files = extract(Format::Cab, &stream.data, &mut budget).unwrap();
            assert_eq!(files[0].data, body);
        }
    }

    /// A compound file appended to an image longer than the start that is
    /// read is found where the image ends.
    #[cfg(all(feature = "ole", feature = "cab"))]
    #[test]
    fn a_compound_file_after_a_long_image_is_found() {
        let cab = stored_cab(&[3u8; 5000]);
        let mut file =
            crate::pe_resource::tests::pe_with_resource(crate::DETECT_HEAD + 512, 10, 1, b"x");
        let end = file.len();
        file.extend(crate::formats::cfb::build(&[("c", &cab)]));
        assert_eq!(super::stub_len(&file), Some(end));
    }

    /// An archive appended to a compound file is not one of its streams, and is
    /// the payload itself.
    #[cfg(all(feature = "ole", feature = "cab"))]
    #[test]
    fn a_cabinet_after_a_compound_file_is_its_own_payload() {
        let compound = crate::formats::cfb::build(&[("c", &[7u8; 5000])]);
        let cab = stored_cab(b"appended");
        let file = mz_stub(&[&compound[..], &cab].concat(), 1024);
        assert_eq!(super::stub_len(&file), Some(1024 + compound.len()));
    }

    /// A ZIP local file header of a stored entry named `name`, as a writer
    /// makes it (with `flags`), then `body` and the start of the directory.
    pub(crate) fn zip_entry_with(name: &[u8], flags: u16, body: &[u8]) -> Vec<u8> {
        let mut z = b"PK\x03\x04".to_vec();
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&flags.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        // 12:00:00 on 2024-06-15.
        z.extend_from_slice(&0x6000u16.to_le_bytes());
        z.extend_from_slice(&0x58CFu16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name);
        z.extend_from_slice(body);
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&[0; 42]);
        z
    }

    /// A ZIP of one stored entry that holds `body`.
    pub(crate) fn zip_entry(body: &[u8]) -> Vec<u8> {
        zip_entry_with(b"a.txt", 0, body)
    }

    /// A RAR 4 main header as a writer makes it: the marker, then the header
    /// with the low half of its CRC-32 in front.
    pub(crate) fn rar4_header() -> Vec<u8> {
        let mut body = vec![0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0];
        let crc = (crc32fast::hash(&body) & 0xFFFF) as u16;
        let mut h = b"Rar!\x1a\x07\x00".to_vec();
        h.extend_from_slice(&crc.to_le_bytes());
        h.append(&mut body);
        h
    }

    /// A RAR 5 main header as a writer makes it: the marker, the CRC-32 of the
    /// size and the header, the size, then the header (of type `kind`, flags 0,
    /// archive flags 0).
    pub(crate) fn rar5_header_of(kind: u8) -> Vec<u8> {
        let body = [3u8, kind, 0, 0];
        let mut h = b"Rar!\x1a\x07\x01\x00".to_vec();
        h.extend_from_slice(&crc32fast::hash(&body[..]).to_le_bytes());
        h.extend_from_slice(&body);
        h
    }

    pub(crate) fn rar5_header() -> Vec<u8> {
        rar5_header_of(1)
    }

    /// The payload is found as far into the file as detection looks, whatever
    /// the buffer limit: the search holds a window at a time.
    #[test]
    fn a_payload_past_the_buffer_limit_is_found() {
        let zip = zip_entry(b"local-header::MALWARETEST::body");
        let blob = mz_stub(&zip, 64 * 1024);
        assert!(looks_like_sfx(&blob));
        let limits = Limits {
            max_buffer_bytes: 16 * 1024,
            ..Limits::default()
        };
        let entries = extract(Format::Sfx, &blob, &mut Budget::new(limits)).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].data.starts_with(b"PK\x03\x04"));
    }

    #[test]
    fn carves_appended_zip_payload() {
        let zip = zip_entry(b"local-header::MALWARETEST::body");
        let blob = mz_stub(&zip, 200);
        assert!(looks_like_sfx(&blob));

        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Sfx, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "sfx-payload");
        // The member starts exactly at the archive magic and carries the payload.
        assert!(entries[0].data.starts_with(b"PK\x03\x04"));
        assert!(entries[0].data.windows(11).any(|w| w == b"MALWARETEST"));
    }

    /// A 7z signature header with a start-header CRC that checks out.
    pub(crate) fn sevenz_header() -> Vec<u8> {
        let mut h = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
        let next = [19u64.to_le_bytes(), 0u64.to_le_bytes()].concat();
        let start = [&next[..], &0u32.to_le_bytes()].concat();
        h.extend_from_slice(&crc32fast::hash(&start).to_le_bytes());
        h.extend_from_slice(&start);
        h
    }

    #[test]
    fn carves_appended_7z_payload() {
        let mut seven = sevenz_header();
        seven.extend_from_slice(b"----MALWARETEST----");
        let blob = mz_stub(&seven, 512);
        assert!(looks_like_sfx(&blob));

        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Sfx, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].data.starts_with(b"7z\xBC\xAF\x27\x1C"));
        assert!(entries[0].data.windows(11).any(|w| w == b"MALWARETEST"));
    }

    /// What `arj a` writes on Unix: host OS 2 after the two version bytes, then
    /// the flags byte (0x10). The check once read the flags as the host OS and
    /// passed over every ARJ archive behind a stub whose flags were above 11.
    #[test]
    fn an_arj_header_is_judged_by_its_host_os_and_not_by_its_flags() {
        let mut real = arj_header(&[0x22, 0x0B, 0x01, 0x02, 0x10, 0x00, 0x02]);
        assert!(plausible_arj_header(&real, 0));
        assert!(looks_like_sfx(&mz_stub(&real, 512)));
        // A host OS past the defined values still fails the check.
        real[7] = 12;
        assert!(!plausible_arj_header(&real, 0));
        assert!(!looks_like_sfx(&mz_stub(&real, 512)));
    }

    /// An ARJ main header as `arj` writes it: the magic, the size of the
    /// header bytes, the bytes (`fixed` then zeros up to 41), and their CRC-32.
    pub(crate) fn arj_header(fixed: &[u8]) -> Vec<u8> {
        let mut bytes = fixed.to_vec();
        bytes.resize(41, 0);
        let mut h = vec![0x60, 0xEA];
        h.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        h.extend_from_slice(&bytes);
        h.extend_from_slice(&crc32fast::hash(&bytes).to_le_bytes());
        h
    }

    /// The header fields pass for chance bytes in compressed data; the CRC-32
    /// after the header does not, whichever byte of the header or the CRC is
    /// off, and a header cut before its CRC is not one.
    #[test]
    fn an_arj_header_is_turned_down_without_its_crc() {
        let real = arj_header(&[0x22, 0x0B, 0x01, 0x02, 0x10, 0x00, 0x02]);
        assert!(plausible_arj_header(&real, 0));
        for at in [4, 20, 44, 45, 48] {
            let mut h = real.clone();
            h[at] ^= 1;
            assert!(!plausible_arj_header(&h, 0), "byte {at}");
        }
        assert!(!plausible_arj_header(&real[..real.len() - 1], 0));
        assert!(!looks_like_sfx(&mz_stub(&real[..real.len() - 1], 512)));
    }

    /// The archives of the tests and fuzz corpus carry headers that check out.
    #[test]
    fn real_arj_archives_pass_the_header_check() {
        for blob in [
            &include_bytes!("../../tests/fixtures/sample.arj")[..],
            &include_bytes!("../../tests/fixtures/sample_garbled.arj")[..],
        ] {
            assert!(plausible_arj_header(blob, 0));
            assert!(looks_like_sfx(&mz_stub(blob, 512)));
        }
    }

    /// From a live installer: a tool that handles 7z holds the six-byte magic
    /// in its own data. Carved as a payload, it read as a broken 7z archive and
    /// made the executable `UNSCANNABLE`.
    #[test]
    fn a_7z_magic_without_its_start_header_is_passed_over() {
        let mut junk = b"7z\xBC\xAF\x27\x1C".to_vec();
        junk.extend_from_slice(&[0x5a; 40]);
        assert!(!looks_like_sfx(&mz_stub(&junk, 512)));

        let mut blob = mz_stub(&junk, 512);
        blob.extend_from_slice(&sevenz_header());
        assert_eq!(find_embedded_archive(&blob), Some((512 + junk.len(), "7z")));
    }

    /// From a live installer: the executable of a cabinet tool holds `MSCF` and
    /// four zeros in the names of its C++ types. Carved as a payload, it read as
    /// a broken cabinet and made the executable `UNSCANNABLE`. A cabinet is
    /// version 1.3, and its size and the offset of its first file are in order.
    #[test]
    fn a_cabinet_magic_without_the_rest_of_its_header_is_passed_over() {
        use std::io::Write;
        let mut junk = b"MSCF\0\0\0\0".to_vec();
        junk.extend_from_slice(&[0xc4, 0x1f, 0x40, 0, 0, 0, 0, 0, 0x2e, 0x3f, 0x41, 0x56]);
        junk.extend_from_slice(b"CNode@@\0\x65\x40\x40\0\0\0\0\0");
        assert!(!looks_like_sfx(&mz_stub(&junk, 512)));

        let mut builder = ::cab::CabinetBuilder::new();
        builder
            .add_folder(::cab::CompressionType::None)
            .add_file("a.txt");
        let mut w = builder.build(std::io::Cursor::new(Vec::new())).unwrap();
        while let Some(mut f) = w.next_file().unwrap() {
            f.write_all(b"MALWARETEST").unwrap();
        }
        let real = w.finish().unwrap().into_inner();
        assert!(looks_like_sfx(&mz_stub(&real, 512)));
        // The junk before the cabinet does not hide it.
        let mut blob = mz_stub(&junk, 512);
        blob.extend_from_slice(&real);
        assert_eq!(
            find_embedded_archive(&blob),
            Some((512 + junk.len(), "cab"))
        );
    }

    /// A help file after an executable's stub is a payload; the `ITSF` of a
    /// program that handles them, with no header after it, is not.
    #[test]
    fn a_chm_magic_without_its_header_is_passed_over() {
        let chm = include_bytes!("../../tests/fixtures/chm/benign-lzx.chm");
        assert!(plausible_chm_header(chm, 0));
        assert!(looks_like_sfx(&mz_stub(chm, 512)));
        let broken = |at: usize, to: u8| {
            let mut c = chm.to_vec();
            c[at] = to;
            c
        };
        for (what, c) in [
            ("version", broken(4, 4)),
            ("header length", broken(8, 0x58)),
            ("GUID", broken(0x18, 0)),
            ("directory offset", broken(0x48, 0x79)),
            ("directory magic", broken(0x78, b'X')),
            ("directory version", broken(0x7c, 2)),
        ] {
            assert!(!plausible_chm_header(&c, 0), "{what}");
            assert!(!looks_like_sfx(&mz_stub(&c, 512)), "{what}");
        }
        assert!(
            !plausible_chm_header(&chm[..0x78], 0),
            "cut before the directory"
        );
        let mut blob = mz_stub(b"ITSF and some code", 512);
        let at = blob.len();
        blob.extend_from_slice(chm);
        assert_eq!(find_embedded_archive(&blob), Some((at, "chm")));
    }

    /// An ELF64 header and one program header: a segment of `image` bytes of
    /// the file, which ends the image.
    fn elf_of_image(image: usize) -> Vec<u8> {
        let mut f = vec![0u8; image];
        f[..4].copy_from_slice(b"\x7fELF");
        // 64-bit, little-endian.
        f[4] = 2;
        f[5] = 1;
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&1u16.to_le_bytes());
        f[58..60].copy_from_slice(&64u16.to_le_bytes());
        // The segment: type, offset, and size in the file.
        f[64..68].copy_from_slice(&1u32.to_le_bytes());
        f[72..80].copy_from_slice(&0u64.to_le_bytes());
        f[96..104].copy_from_slice(&(image as u64).to_le_bytes());
        f
    }

    /// An archive after the last segment of an ELF file is found as one after
    /// a PE's image is, past the start that is searched too, and as far on as
    /// the bytes after the image that are read.
    #[test]
    fn an_archive_after_the_image_of_an_elf_is_found() {
        let zip = zip_entry(b"local-header::MALWARETEST::body");
        let image = crate::DETECT_HEAD + 4096;
        let with_gap = |gap: usize| {
            let mut f = elf_of_image(image);
            f.resize(image + gap, 0);
            f.extend_from_slice(&zip);
            f
        };
        let near = with_gap(300);
        assert_eq!(crate::detect(&near), Some(Format::Sfx));
        assert_eq!(stub_len(&near), Some(image + 300));
        // Past the bytes read after the image.
        assert_eq!(crate::detect(&with_gap(AFTER_IMAGE + 10)), None);
        // A file that is not an ELF has no image to be after.
        let mut not_elf = near.clone();
        not_elf[0] = b'Y';
        assert_eq!(crate::detect(&not_elf), None);
    }

    /// IExpress keeps its cabinet in a `CABINET` resource, wherever the
    /// executable puts it: past the start that is searched too. The same bytes
    /// in a resource of another name are not looked for there.
    #[test]
    fn the_cabinet_of_an_iexpress_resource_is_found_past_the_start() {
        use crate::pe_resource::tests::pe_with_text_resource;
        use std::io::Write;
        let mut builder = ::cab::CabinetBuilder::new();
        builder
            .add_folder(::cab::CompressionType::None)
            .add_file("a.txt");
        let mut w = builder.build(std::io::Cursor::new(Vec::new())).unwrap();
        while let Some(mut f) = w.next_file().unwrap() {
            f.write_all(b"MALWARETEST").unwrap();
        }
        let cab = w.finish().unwrap().into_inner();
        let raw = crate::DETECT_HEAD + 512;
        let pe = pe_with_text_resource(raw, 10, "CABINET", &cab);
        let at = raw + 88 + 2 + 14;
        assert_eq!(crate::detect(&pe), Some(Format::Sfx));
        assert_eq!(stub_len(&pe), Some(at));
        // Not a cabinet in it, or another name.
        let junk = pe_with_text_resource(raw, 10, "CABINET", &[0x5a; 64]);
        assert_eq!(crate::detect(&junk), None);
        let other = pe_with_text_resource(raw, 10, "CABINETS", &cab);
        assert_eq!(crate::detect(&other), None);
    }

    /// Each condition of the cabinet header is checked on its own: the version
    /// (1.3), the size, and the offset of the first file entry. The magic and
    /// the offsets are right in every case, so only the field changed turns the
    /// header down.
    #[test]
    fn a_cabinet_header_is_turned_down_by_each_of_its_fields() {
        use std::io::Write;
        let mut builder = ::cab::CabinetBuilder::new();
        builder
            .add_folder(::cab::CompressionType::None)
            .add_file("a.txt");
        let mut w = builder.build(std::io::Cursor::new(Vec::new())).unwrap();
        while let Some(mut f) = w.next_file().unwrap() {
            f.write_all(b"MALWARETEST").unwrap();
        }
        let real = w.finish().unwrap().into_inner();
        assert!(plausible_cab_header(&real, 0));
        let size = u32::from_le_bytes([real[8], real[9], real[10], real[11]]);
        let files = u32::from_le_bytes([real[16], real[17], real[18], real[19]]);
        assert!((36..=size).contains(&files));
        type Edit<'a> = (&'a str, &'a dyn Fn(&mut Vec<u8>));
        let edits: [Edit; 6] = [
            ("minor version", &|h| h[24] = 2),
            ("major version", &|h| h[25] = 2),
            ("size below a header", &|h| {
                h[8..12].copy_from_slice(&35u32.to_le_bytes())
            }),
            ("first file before the header", &|h| {
                h[16..20].copy_from_slice(&35u32.to_le_bytes())
            }),
            ("first file past the size", &|h| {
                h[16..20].copy_from_slice(&(size + 1).to_le_bytes())
            }),
            ("cut short", &|h| h.truncate(25)),
        ];
        for (what, edit) in edits {
            let mut h = real.clone();
            edit(&mut h);
            assert!(!plausible_cab_header(&h, 0), "{what}");
        }
        // A reserved field that is not zero does not turn it down.
        let mut odd = real.clone();
        odd[4] = 1;
        assert!(plausible_cab_header(&odd, 0));
    }

    /// The ZIP signature is in the data of programs that handle ZIP files (the
    /// code of `zip`, `gpg`, `7z`, libmagic). A local header is taken only when
    /// its fields are those of a writer's, and what follows its data is a record.
    #[test]
    fn a_zip_magic_without_a_local_header_is_passed_over() {
        let real = zip_entry(b"local-header::MALWARETEST::body");
        assert!(plausible_zip_header(&real, 0));
        assert!(looks_like_sfx(&mz_stub(&real, 512)));
        let broken = |at: usize, to: u8| {
            let mut z = real.clone();
            z[at] = to;
            z
        };
        for (what, z) in [
            ("version", broken(4, 200)),
            ("reserved flag", broken(7, 0x10)),
            ("method", broken(8, 7)),
            ("hour", broken(11, 0xF8)),
            ("month", broken(12, 0)),
            ("empty name", {
                let mut z = broken(26, 0);
                z[27] = 0;
                z
            }),
            ("control character in the name", broken(30, 0x01)),
            ("stored sizes that differ", broken(18, 0xFF)),
            ("no record after the data", broken(30 + 5 + 31, b'X')),
        ] {
            assert!(!plausible_zip_header(&z, 0), "{what}");
            assert!(!looks_like_sfx(&mz_stub(&z, 512)), "{what}");
        }
        // A cut that leaves no room for the check of what follows is not held
        // against it, and a header cut short is no header.
        assert!(plausible_zip_header(&real[..30 + 5 + 31], 0));
        assert!(!plausible_zip_header(&real[..33], 0));
        // The magic of the program's data is passed over for the entry after it.
        let mut blob = mz_stub(b"PK\x03\x04 and noise, no header", 512);
        let at = blob.len();
        blob.extend_from_slice(&real);
        assert_eq!(find_embedded_archive(&blob), Some((at, "zip")));
        // A data descriptor, and a ZIP64 entry, have no sizes to follow.
        let mut z = real.clone();
        z[6] = 8;
        z[30 + 5 + 31] = b'X';
        assert!(plausible_zip_header(&z, 0));
        let mut z = real.clone();
        z[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(plausible_zip_header(&z, 0));
    }

    /// Both RAR formats checksum their main header; the marker alone is in the
    /// data of programs that handle RAR files.
    #[test]
    fn a_rar_marker_without_a_main_header_is_passed_over() {
        for (what, real) in [("RAR 4", rar4_header()), ("RAR 5", rar5_header())] {
            assert!(plausible_rar_header(&real, 0), "{what}");
            assert!(looks_like_sfx(&mz_stub(&real, 512)), "{what}");
            for at in 7..real.len() {
                let mut h = real.clone();
                h[at] ^= 1;
                assert!(!plausible_rar_header(&h, 0), "{what}: byte {at}");
            }
            assert!(!plausible_rar_header(&real[..real.len() - 1], 0), "{what}");
            assert!(!looks_like_sfx(&mz_stub(&real[..8], 512)), "{what}");
        }
        // Neither version byte.
        let mut other = rar5_header();
        other[6] = 2;
        assert!(!plausible_rar_header(&other, 0));
        // An archive with encrypted headers opens with its encryption header,
        // and no other header type opens an archive.
        assert!(plausible_rar_header(&rar5_header_of(4), 0));
        assert!(!plausible_rar_header(&rar5_header_of(2), 0));
    }

    /// A RAR 5 main header is at most 2 MiB (its size is a vint of 3 bytes in
    /// the format).
    #[test]
    fn a_rar5_header_over_2_mib_is_not_a_header() {
        let with_size = |n: usize| {
            let mut body = Vec::new();
            let mut v = n as u64;
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    body.push(b);
                    break;
                }
                body.push(b | 0x80);
            }
            let sized = body.len() + n;
            body.extend_from_slice(&[1, 0, 0]);
            body.resize(sized, 0);
            let mut h = b"Rar!\x1a\x07\x01\x00".to_vec();
            h.extend_from_slice(&crc32fast::hash(&body).to_le_bytes());
            h.extend_from_slice(&body);
            h
        };
        assert!(plausible_rar_header(&with_size(2 << 20), 0));
        assert!(!plausible_rar_header(&with_size((2 << 20) + 1), 0));
        // A wrong checksum is seen up to the size that is checked, and a longer
        // header is an archive for its reader to report.
        for (size, plausible) in [(1 << 16, false), ((1 << 16) + 1, true)] {
            let mut h = with_size(size);
            h[8] ^= 1;
            assert_eq!(plausible_rar_header(&h, 0), plausible, "{size}");
        }
    }

    /// The payload is found in the executable's start, or in the bytes after
    /// its image, and nowhere else: detection and the reader agree, held in
    /// memory or read through a cache.
    #[test]
    fn a_payload_is_found_in_the_start_or_after_the_image() {
        use crate::source::{BlockCache, ByteSource};
        let zip = &zip_entry(b"local-header::MALWARETEST::body")[..];
        let found = |blob: &[u8]| {
            let held = looks_like_sfx(blob);
            let cache =
                BlockCache::with_sizes(std::io::Cursor::new(blob.to_vec()), 4093, 64 * 4093)
                    .unwrap();
            let via = crate::detect(&cache) == Some(Format::Sfx);
            assert_eq!(held, via);
            let reader = regions(&cache);
            assert_eq!(held, !reader.is_empty());
            let start = cache.window(0, crate::DETECT_HEAD);
            payload_at(&start, &|o, n| cache.window(o, n), blob.len()).map(|(off, _)| off)
        };
        // In the start.
        assert_eq!(found(&mz_stub(zip, 4096)), Some(4096));
        // After an image that ends past the start, and further on.
        let image =
            crate::pe_resource::tests::pe_with_resource(crate::DETECT_HEAD + 512, 10, 1, b"x");
        let end = image.len();
        let mut blob = image.clone();
        blob.resize(end + 300, 0);
        blob.extend_from_slice(zip);
        assert_eq!(found(&blob), Some(end + 300));
        let mut far = image.clone();
        far.resize(end + AFTER_IMAGE + 10, 0);
        far.extend_from_slice(zip);
        assert_eq!(found(&far), None);
        // Past the start of an executable with no image to place it after.
        let mut bare = mz_stub(b"", crate::DETECT_HEAD + 100);
        bare.extend_from_slice(zip);
        assert_eq!(found(&bare), None);
    }

    #[test]
    fn bare_archive_at_offset_zero_is_not_sfx() {
        // A zip that begins at offset 0 must go through normal detection, not
        // the SFX carver.
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend_from_slice(&[0u8; 100]);
        assert!(!looks_like_sfx(&zip));
    }

    #[test]
    fn executable_without_payload_is_not_sfx() {
        let mut blob = vec![b'M', b'Z'];
        blob.extend_from_slice(&[0u8; 500]);
        assert!(!looks_like_sfx(&blob));
        let mut budget = Budget::new(Limits::default());
        assert!(extract(Format::Sfx, &blob, &mut budget).unwrap().is_empty());
    }

    #[test]
    fn truncated_and_garbage_do_not_panic() {
        let mut budget = Budget::new(Limits::default());
        for input in [b"".as_slice(), b"M", b"MZ", &[0x60], b"PK\x03\x04"] {
            let _ = extract(Format::Sfx, &input, &mut budget).unwrap();
        }
    }

    #[cfg(feature = "squashfs")]
    #[test]
    fn the_filesystem_of_an_appimage_is_found() {
        let mut image = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(
                &include_bytes!("../../tests/fixtures/fs/squashfs_gzip.img.gz")[..],
            ),
            &mut image,
        )
        .unwrap();
        let file = [&elf_of_image(4096)[..], &image].concat();
        assert_eq!(crate::detect(&file), Some(Format::Sfx));
        let got = extract(Format::Sfx, &file, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, image);
    }
}
