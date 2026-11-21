//! Where an address in memory (an RVA) is in the file.
//!
//! The readers that look at a PE do not agree on this for a malformed one, and
//! each [`Reading`] is one of the rules. They agree for an ordinary file.

use super::header::{LOADER_MAX_SECTIONS, Pe, Section};

/// The unit a section's size in memory is rounded up to.
const PAGE: u64 = 0x1000;

/// Which rule maps an RVA to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// The Windows loader's: an address is in a section when it is below the
    /// virtual size (the raw size when that is 0) rounded up to a page, and
    /// below the raw size, because only the raw size is in the file. An
    /// address below `SizeOfHeaders` that no section maps is the same offset:
    /// the loader maps the headers there, and the sections over them. The first
    /// section that maps it wins, and the raw pointer is as the header gives
    /// it.
    Loader,
    /// clamscan's, measured on 1.4.3. A section's data starts at its pointer
    /// rounded down ([`data_start`]), a section with no raw data is not
    /// mapped, and the last section that maps an address wins. The headers map
    /// up to `SizeOfHeaders` rounded to the section alignment, or the lowest
    /// section if that is lower. The table readers ([`RvaMap::offset`]) size a
    /// section as the loader's own file mapping does, up to a page past its
    /// raw data; the entry point ([`RvaMap::entry`]) is in a section up to
    /// the larger of its virtual and raw sizes.
    Clamscan,
    /// libyara's and yara-x's: the lowest section sets what is below it, and
    /// for the rest the section that holds the address and starts last wins.
    /// The first 96 sections are read, as yara-x does.
    YaraX,
}

/// The pieces of a section header a map needs.
#[derive(Debug, Clone, Copy)]
struct Part {
    address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_pointer: u32,
}

/// An RVA to file offset map of one PE, by one [`Reading`].
#[derive(Debug, Clone)]
pub struct RvaMap {
    reading: Reading,
    parts: Vec<Part>,
    file_alignment: u32,
    section_alignment: u32,
    size_of_headers: u32,
    /// [`Reading::Clamscan`]: the RVAs below this and that no section maps
    /// are the same offset in the file.
    header_end: u32,
}

/// Where the data of a section starts in the file, for a pointer in its header
/// and the file alignment of the PE, as clamscan places it (measured on
/// 1.4.3): the pointer as it is if the alignment is 0; rounded down to the
/// alignment if that is a power of two up to 0x400; else rounded down to
/// 0x200. libyara and yara-x round to the smaller of the alignment and 0x200,
/// then to 0x200 when the section alignment is 0x1000 or more (see
/// [`Reading::YaraX`]).
pub fn data_start(pointer: u32, file_alignment: u32) -> u32 {
    match file_alignment {
        0 => pointer,
        alignment if alignment.is_power_of_two() && alignment <= 0x400 => {
            pointer & !(alignment - 1)
        }
        _ => pointer & !0x1ff,
    }
}

/// How many bytes of data a section has in the file, for the raw size in its
/// header and the file alignment of the PE, as clamscan counts them (measured
/// on 1.4.3, with [`data_start`] for where they start): the size as it is if the
/// alignment is 0; rounded up to the alignment if that is a power of two up to
/// 0x400; else rounded up to 0x200.
pub fn data_size(raw_size: u32, file_alignment: u32) -> u64 {
    let size = u64::from(raw_size);
    match file_alignment {
        0 => size,
        alignment if alignment.is_power_of_two() && alignment <= 0x400 => {
            size.next_multiple_of(u64::from(alignment))
        }
        _ => size.next_multiple_of(0x200),
    }
}

/// How far a section reaches in memory from its address, for the loader: its
/// virtual size, or its raw size when it has none, rounded up to a page.
fn loader_extent(s: &Section) -> u64 {
    let size = if s.virtual_size == 0 {
        s.raw_size
    } else {
        s.virtual_size
    };
    u64::from(size).next_multiple_of(PAGE)
}

/// Whether the loader has `rva` in the section, in memory.
pub(crate) fn loader_holds(s: &Section, rva: u32) -> bool {
    rva.checked_sub(s.virtual_address)
        .is_some_and(|at| u64::from(at) < loader_extent(s))
}

/// `n` rounded up to a whole page. An address of a section maps to the file
/// from the start of its data for as many bytes as the parse of a PE reads:
/// those of the data, and the padding that follows them up to the file
/// alignment, at most a page of it.
pub(super) fn page_up(n: u64) -> u64 {
    n.next_multiple_of(PAGE)
}

/// How many bytes of a section the loader's file mapping reads from its
/// address: the data from its pointer to the end of the raw size rounded to the
/// file alignment (a power of two), at most the raw size and the virtual size
/// rounded up to a page. `pointer` is where the data starts.
fn mapped_size(pointer: u64, raw_size: u64, virtual_size: u64, file_alignment: u64) -> u64 {
    let aligned_end = (pointer + raw_size + file_alignment - 1) & !(file_alignment - 1);
    let size = (aligned_end - (pointer & !0x1ff)).min(page_up(raw_size));
    if virtual_size == 0 {
        size
    } else {
        size.min(page_up(virtual_size))
    }
}

/// `offset` as a `usize`, `usize::MAX` where it does not fit.
fn narrow(offset: u64) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

impl RvaMap {
    /// The map of `pe` by `reading`. A PE with no optional header has no
    /// alignments and no size of headers: nothing maps below its sections.
    pub fn new(pe: &Pe, reading: Reading) -> RvaMap {
        let (file_alignment, section_alignment, size_of_headers) =
            pe.optional.as_ref().map_or((0, 0, 0), |o| {
                (o.file_alignment, o.section_alignment, o.size_of_headers)
            });
        let taken = match reading {
            Reading::YaraX => pe.sections.len().min(LOADER_MAX_SECTIONS),
            _ => pe.sections.len(),
        };
        let parts: Vec<Part> = pe.sections[..taken]
            .iter()
            .map(|s| Part {
                address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_size: s.raw_size,
                raw_pointer: s.raw_pointer,
            })
            .collect();
        // Windows maps `SizeOfHeaders` bytes, clamscan that rounded up to the
        // section alignment, libyara and yara-x everything below the lowest
        // section.
        let header_end = {
            let of_headers = u64::from(size_of_headers);
            let rounded = if section_alignment.is_power_of_two() {
                of_headers.next_multiple_of(u64::from(section_alignment))
            } else {
                of_headers
            };
            let lowest = pe
                .sections
                .iter()
                .map(|s| u64::from(s.virtual_address))
                .min();
            u32::try_from(lowest.map_or(rounded, |lowest| rounded.min(lowest))).unwrap_or(u32::MAX)
        };
        RvaMap {
            reading,
            parts,
            file_alignment,
            section_alignment,
            size_of_headers,
            header_end,
        }
    }

    pub fn reading(&self) -> Reading {
        self.reading
    }

    /// Where `rva` is in the file, if the reading maps it. The offset may be
    /// past the end of the object: that is the caller's check. One past what
    /// `usize` holds is `usize::MAX`, so that a 32-bit build maps what a
    /// 64-bit one does, to a place no object reaches.
    pub fn offset(&self, rva: u32) -> Option<usize> {
        match self.reading {
            Reading::Loader => self.loader(rva).map(narrow),
            Reading::Clamscan => self.clamscan(rva, false).map(narrow),
            Reading::YaraX => self.yarax(rva),
        }
    }

    /// Where the entry point `rva` is in the file. Only [`Reading::Clamscan`]
    /// has a rule of its own for it (see there); the others answer as
    /// [`RvaMap::offset`] does.
    pub fn entry(&self, rva: u32) -> Option<u64> {
        match self.reading {
            Reading::Clamscan => self.clamscan(rva, true),
            _ => self.offset(rva).map(|at| at as u64),
        }
    }

    fn loader(&self, rva: u32) -> Option<u64> {
        for s in &self.parts {
            let Some(at) = rva.checked_sub(s.address) else {
                continue;
            };
            let size = if s.virtual_size == 0 {
                s.raw_size
            } else {
                s.virtual_size
            };
            if u64::from(at) >= u64::from(size).next_multiple_of(PAGE) || at >= s.raw_size {
                continue;
            }
            return Some(u64::from(s.raw_pointer) + u64::from(at));
        }
        (rva < self.size_of_headers).then_some(u64::from(rva))
    }

    fn clamscan(&self, rva: u32, entry: bool) -> Option<u64> {
        // The file alignment as the loader's file mapping takes it: a power of
        // two, 0x200 when it is not.
        let alignment = Some(self.file_alignment)
            .filter(|a| a.is_power_of_two())
            .map_or(0x200, u64::from);
        let rva = u64::from(rva);
        for s in self.parts.iter().rev().filter(|s| s.raw_size != 0) {
            let start = u64::from(data_start(s.raw_pointer, self.file_alignment));
            let size = if entry {
                u64::from(s.virtual_size.max(s.raw_size))
            } else {
                mapped_size(
                    start,
                    u64::from(s.raw_size),
                    u64::from(s.virtual_size),
                    alignment,
                )
            };
            let at = rva.wrapping_sub(u64::from(s.address));
            if rva >= u64::from(s.address) && at < size {
                return Some(start + at);
            }
        }
        // The headers, which the tables of a packer may lie in. They are a
        // section of their own from RVA 1 (RVA 0 is no table) for the table
        // readers, which size it as any other.
        if entry {
            return (rva < u64::from(self.header_end)).then_some(rva);
        }
        let end = u64::from(self.header_end);
        if end > 1 && rva >= 1 && rva - 1 < mapped_size(1, end - 1, 0, alignment) {
            return Some(rva);
        }
        None
    }

    /// Portions derived from yara-x (BSD-3-Clause), see LICENSE-YARA-X: its
    /// `pe/rva2off.rs`, ported (libyara 4.5.2 does the same in the cases
    /// measured).
    fn yarax(&self, rva: u32) -> Option<usize> {
        let lowest = self.parts.iter().map(|s| s.address).min();
        if matches!(lowest, Some(x) if rva < x) {
            return usize::try_from(rva).ok();
        }
        let (mut section_rva, mut section_offset, mut section_raw_size) = (0u32, 0u32, 0u32);
        for s in &self.parts {
            let size = s.virtual_size.max(s.raw_size);
            let start = s.address;
            let end = start.saturating_add(size);
            if section_rva <= s.address && (start..end).contains(&rva) {
                section_rva = s.address;
                section_offset = s.raw_pointer;
                section_raw_size = s.raw_size;
                let file_alignment = self.file_alignment.min(0x200);
                if let Some(rem) = section_offset.checked_rem(file_alignment) {
                    section_offset -= rem;
                }
                if self.section_alignment >= 0x1000 {
                    section_offset = section_offset.saturating_sub(section_offset % 0x200);
                }
            }
        }
        if rva.saturating_sub(section_rva) >= section_raw_size {
            return None;
        }
        usize::try_from(section_offset.saturating_add(rva - section_rva)).ok()
    }
}
