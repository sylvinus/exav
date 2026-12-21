//! The headers of a PE executable: the DOS header's `e_lfanew`, the COFF
//! header, the optional header with its data directories, and the section
//! table.
//!
//! The reader reports what the headers say and does not judge them: a section
//! count in some range, a magic, a table that must lie whole in the file are
//! checks of the caller. It reads through a [`Window`], so a caller that holds
//! only part of the object, or an object of any size, reads the same fields as
//! one that holds all of it, and there is one compiled copy of the parse.
//!
//! What is laid out how:
//!
//! - The optional header is PE32+ for the magic 0x20b and PE32 for any other
//!   value; the magic is kept as the file has it.
//! - A field is read from where the format puts it, whatever
//!   `SizeOfOptionalHeader` says, and a section table starts where that size
//!   says. A table of data directories is as long as `NumberOfRvaAndSizes`,
//!   at most 16, and as the bytes allow; [`Pe::directory`] follows the count,
//!   [`Pe::directory_in_header`] also needs the entry inside the declared
//!   size, [`Pe::directory_raw`] only the bytes.
//! - A long section name (`/` and a number) is the eight bytes it is: the
//!   string table is not read.

use std::borrow::Cow;

use super::field;

/// Up to `len` bytes of an object from `off`, fewer where it ends.
pub type Window<'w> = dyn Fn(usize, usize) -> Cow<'w, [u8]> + 'w;

/// The window of a slice: borrowed, and clamped to the slice.
pub fn slice_window(data: &[u8], off: usize, len: usize) -> Cow<'_, [u8]> {
    let start = off.min(data.len());
    let end = off.saturating_add(len).min(data.len());
    Cow::Borrowed(&data[start..end])
}

/// The optional header magic of a PE32 image.
pub const PE32: u16 = 0x10b;
/// The optional header magic of a PE32+ image.
pub const PE32_PLUS: u16 = 0x20b;
/// The size of the table of data directories.
pub const DIRECTORIES: usize = 16;
/// The most sections the Windows loader takes: the bound of the callers that
/// judge a file by it. The reader itself reads every section there is.
pub const LOADER_MAX_SECTIONS: usize = 96;

/// The bytes of the optional header that are read: the fixed fields and the 16
/// data directories of either magic.
const OPTIONAL_READ: usize = 0x100;

pub(crate) fn le16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn le32(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        d.get(o..o.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// An entry of the data directory table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDirectory {
    /// The address in memory (RVA) of the table; for the certificate table, a
    /// file offset.
    pub address: u32,
    pub size: u32,
}

impl DataDirectory {
    /// Whether both fields are 0: the table is absent.
    pub fn is_empty(&self) -> bool {
        self.address == 0 && self.size == 0
    }
}

/// A section header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub relocations_pointer: u32,
    pub line_numbers_pointer: u32,
    pub relocations: u16,
    pub line_numbers: u16,
    pub characteristics: u32,
}

impl Section {
    fn parse(s: &[u8; field::SECTION_SIZE]) -> Section {
        let w = |o: usize| le32(s, o).unwrap_or(0);
        let h = |o: usize| le16(s, o).unwrap_or(0);
        Section {
            name: s[..8].try_into().unwrap_or_default(),
            virtual_size: w(field::SECTION_VIRTUAL_SIZE),
            virtual_address: w(field::SECTION_VIRTUAL_ADDRESS),
            raw_size: w(field::SECTION_RAW_SIZE),
            raw_pointer: w(field::SECTION_RAW_POINTER),
            relocations_pointer: w(24),
            line_numbers_pointer: w(28),
            relocations: h(32),
            line_numbers: h(34),
            characteristics: w(36),
        }
    }

    /// The name up to its first NUL.
    pub fn name_bytes(&self) -> &[u8] {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        &self.name[..end]
    }
}

/// The COFF file header, and the magic that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coff {
    pub machine: u16,
    /// The section count the file declares.
    pub section_count: u16,
    pub timestamp: u32,
    pub symbol_table: u32,
    pub symbol_count: u32,
    pub optional_size: u16,
    pub characteristics: u16,
    /// The first two bytes of the optional header, if the window has them.
    pub magic: Option<u16>,
}

impl Coff {
    /// The COFF header of the PE signature at `at`. `None` if the window has
    /// no `PE\0\0` and the 20 bytes after it there.
    pub fn read(window: &Window, at: usize) -> Option<Coff> {
        let h = window(at, field::COFF_END + 2);
        if h.len() < field::COFF_END || !h.starts_with(b"PE\0\0") {
            return None;
        }
        Some(Coff {
            machine: le16(&h, field::COFF_MACHINE)?,
            section_count: le16(&h, field::COFF_SECTIONS)?,
            timestamp: le32(&h, field::COFF_TIMESTAMP)?,
            symbol_table: le32(&h, field::COFF_SYMBOL_TABLE)?,
            symbol_count: le32(&h, field::COFF_SYMBOLS)?,
            optional_size: le16(&h, field::COFF_OPTIONAL_SIZE)?,
            characteristics: le16(&h, field::COFF_CHARACTERISTICS)?,
            magic: le16(&h, field::COFF_END),
        })
    }
}

/// The optional header, laid out as PE32+ for the magic [`PE32_PLUS`] and as
/// PE32 for any other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Optional {
    pub magic: u16,
    pub linker: (u8, u8),
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub entry_point: u32,
    pub base_of_code: u32,
    /// PE32 only.
    pub base_of_data: Option<u32>,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    /// `NumberOfRvaAndSizes` as the file says it.
    pub directory_count: u32,
    /// The entries of the table the bytes held, at most 16, whatever the
    /// count is.
    directories: Vec<DataDirectory>,
    /// Whether the bytes held fewer entries than the count says (16 at most).
    pub directories_cut: bool,
}

impl Optional {
    fn parse(o: &[u8]) -> Option<Optional> {
        let magic = le16(o, 0)?;
        let wide = magic == PE32_PLUS;
        let fixed = if wide {
            field::OPT64_DIRECTORIES
        } else {
            field::OPT32_DIRECTORIES
        };
        if o.len() < fixed {
            return None;
        }
        let w = |at: usize| le32(o, at).unwrap_or(0);
        let h = |at: usize| le16(o, at).unwrap_or(0);
        let pair = |at: usize| (h(at), h(at + 2));
        let directory_count = w(fixed - 4);
        let wanted = usize::try_from(directory_count).map_or(DIRECTORIES, |n| n.min(DIRECTORIES));
        let present = ((o.len() - fixed) / 8).min(DIRECTORIES);
        let directories = (0..present)
            .map(|i| DataDirectory {
                address: w(fixed + 8 * i),
                size: w(fixed + 8 * i + 4),
            })
            .collect();
        Some(Optional {
            magic,
            linker: (o[2], o[3]),
            size_of_code: w(4),
            size_of_initialized_data: w(8),
            size_of_uninitialized_data: w(12),
            entry_point: w(field::OPT_ENTRY),
            base_of_code: w(20),
            base_of_data: (!wide).then(|| w(24)),
            image_base: if wide { le64(o, 24)? } else { u64::from(w(28)) },
            section_alignment: w(32),
            file_alignment: w(field::OPT_FILE_ALIGNMENT),
            os_version: pair(40),
            image_version: pair(44),
            subsystem_version: pair(48),
            size_of_image: w(field::OPT_SIZE_OF_IMAGE),
            size_of_headers: w(field::OPT_SIZE_OF_HEADERS),
            checksum: w(field::OPT_CHECKSUM),
            subsystem: h(68),
            dll_characteristics: h(70),
            directory_count,
            directories_cut: present < wanted,
            directories,
        })
    }

    /// Where the table of data directories starts, from the optional header.
    pub fn directories_at(&self) -> usize {
        if self.magic == PE32_PLUS {
            field::OPT64_DIRECTORIES
        } else {
            field::OPT32_DIRECTORIES
        }
    }
}

/// The headers of a PE executable, as far as they are there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pe {
    /// Where the PE signature is: `e_lfanew`.
    pub e_lfanew: u32,
    pub machine: u16,
    /// The section count the file header declares. [`Pe::sections`] has the
    /// headers of those that lie in what the window gave.
    pub section_count: u16,
    pub timestamp: u32,
    pub symbol_table: u32,
    pub symbol_count: u32,
    /// `SizeOfOptionalHeader`.
    pub optional_size: u16,
    pub characteristics: u16,
    /// `None` when `SizeOfOptionalHeader` is 0.
    pub optional: Option<Optional>,
    pub sections: Vec<Section>,
    /// Whether the table has fewer sections than the count says.
    pub sections_cut: bool,
    /// The optional header and the section table start here, in the object.
    optional_at: usize,
    table_at: usize,
}

impl Pe {
    /// The headers of the PE in `data`. See [`Pe::read`].
    pub fn parse(data: &[u8]) -> Option<Pe> {
        Pe::read(&|off, len| slice_window(data, off, len))
    }

    /// The headers of the PE `window` shows. `None` if it does not start with
    /// `MZ`, has no `PE\0\0` where `e_lfanew` says, or ends inside the fixed
    /// fields of an optional header that the COFF header declares.
    pub fn read(window: &Window) -> Option<Pe> {
        let dos = window(0, field::DOS_SIZE);
        if dos.len() < field::DOS_SIZE || !dos.starts_with(b"MZ") {
            return None;
        }
        Pe::read_at(window, le32(&dos, field::DOS_E_LFANEW)?)
    }

    /// [`Pe::read`] for a PE signature at `e_lfanew`, with no DOS header
    /// check.
    pub fn read_at(window: &Window, e_lfanew: u32) -> Option<Pe> {
        let at = usize::try_from(e_lfanew).ok()?;
        let coff = Coff::read(window, at)?;
        let optional_at = at.checked_add(field::COFF_END)?;
        let table_at = optional_at.checked_add(usize::from(coff.optional_size))?;
        let optional = if coff.optional_size == 0 {
            None
        } else {
            Some(Optional::parse(&window(optional_at, OPTIONAL_READ))?)
        };
        let table = window(
            table_at,
            usize::from(coff.section_count) * field::SECTION_SIZE,
        );
        let sections: Vec<Section> = table
            .as_chunks::<{ field::SECTION_SIZE }>()
            .0
            .iter()
            .map(Section::parse)
            .collect();
        Some(Pe {
            e_lfanew,
            machine: coff.machine,
            section_count: coff.section_count,
            timestamp: coff.timestamp,
            symbol_table: coff.symbol_table,
            symbol_count: coff.symbol_count,
            optional_size: coff.optional_size,
            characteristics: coff.characteristics,
            optional,
            sections_cut: sections.len() < usize::from(coff.section_count),
            sections,
            optional_at,
            table_at,
        })
    }

    /// Where the headers end according to the COFF header: after the section
    /// table it declares. `None` if the object is not a PE, or the table
    /// would end past `len`, the length of the object. No more than 0x40 and
    /// 24 bytes are read.
    pub fn header_len(window: &Window, len: usize) -> Option<usize> {
        let dos = window(0, field::DOS_SIZE);
        if dos.len() < field::DOS_SIZE || !dos.starts_with(b"MZ") {
            return None;
        }
        let e_lfanew = le32(&dos, field::DOS_E_LFANEW)?;
        let coff = Coff::read(window, usize::try_from(e_lfanew).ok()?)?;
        let end = u64::from(e_lfanew)
            + field::COFF_END as u64
            + u64::from(coff.optional_size)
            + (field::SECTION_SIZE as u64) * u64::from(coff.section_count);
        usize::try_from(end).ok().filter(|&end| end <= len)
    }

    /// Whether the optional header is PE32+.
    pub fn is_64(&self) -> bool {
        self.optional.as_ref().is_some_and(|o| o.magic == PE32_PLUS)
    }

    /// Whether the file says it is a DLL.
    pub fn is_dll(&self) -> bool {
        self.characteristics & field::CHARACTERISTICS_DLL != 0
    }

    /// Where the optional header is in the object.
    pub fn optional_at(&self) -> usize {
        self.optional_at
    }

    /// Where the section table is: after the optional header, as its declared
    /// size says.
    pub fn section_table_at(&self) -> usize {
        self.table_at
    }

    /// Where the entry `i` of the data directory table is in the object.
    pub fn directory_at(&self, i: usize) -> Option<usize> {
        let directories = self.optional.as_ref()?.directories_at();
        self.optional_at
            .checked_add(directories)?
            .checked_add(i.checked_mul(8)?)
    }

    /// Where the checksum is in the object.
    pub fn checksum_at(&self) -> Option<usize> {
        self.optional_at.checked_add(field::OPT_CHECKSUM)
    }

    /// Where the entry of the certificate table is in the object.
    pub fn certificate_entry_at(&self) -> Option<usize> {
        self.directory_at(field::DIRECTORY_CERTIFICATE)
    }

    /// The data directory `i` as the Windows loader reads it: it is there if
    /// the count has it (at most 16 are counted) and the bytes held it,
    /// wherever `SizeOfOptionalHeader` ends.
    pub fn directory(&self, i: usize) -> Option<DataDirectory> {
        let o = self.optional.as_ref()?;
        let counted =
            usize::try_from(o.directory_count).map_or(DIRECTORIES, |n| n.min(DIRECTORIES));
        if i >= counted {
            return None;
        }
        o.directories.get(i).copied()
    }

    /// [`Pe::directory`] for an entry that also lies wholly inside the
    /// optional header `SizeOfOptionalHeader` declares.
    pub fn directory_in_header(&self, i: usize) -> Option<DataDirectory> {
        let o = self.optional.as_ref()?;
        let end = o
            .directories_at()
            .checked_add(i.checked_add(1)?.checked_mul(8)?)?;
        if end > usize::from(self.optional_size) {
            return None;
        }
        self.directory(i)
    }

    /// The entry `i` of the table whatever the count says and the declared
    /// size is, as far as the bytes held it.
    pub fn directory_raw(&self, i: usize) -> Option<DataDirectory> {
        self.optional.as_ref()?.directories.get(i).copied()
    }

    /// The index of the first section that holds `rva` in memory, as
    /// [`Reading::Loader`](super::Reading::Loader) has it.
    pub fn section_index(&self, rva: u32) -> Option<usize> {
        self.sections
            .iter()
            .position(|s| super::map::loader_holds(s, rva))
    }

    /// The [`Extent`] of the PE `window` shows, an object of `len` bytes.
    /// `None` if it is not a PE, or the section table or the data directories
    /// its optional header declares do not lie wholly in it. Headers longer
    /// than `limit` are not read, and `image` is then their end, which is past
    /// `limit` as the image is.
    pub fn extent(window: &Window, len: usize, limit: usize) -> Option<Extent> {
        let headers = Pe::header_len(window, len)?;
        if headers > limit {
            return Some(Extent {
                headers,
                image: headers,
            });
        }
        let head = window(0, headers);
        if head.len() != headers {
            return None;
        }
        let pe = Pe::parse(&head)?;
        if pe.sections_cut || pe.optional.as_ref().is_some_and(|o| o.directories_cut) {
            return None;
        }
        let of_headers = pe
            .optional
            .as_ref()
            .map_or(0, |o| u64::from(o.size_of_headers));
        let image = pe
            .sections
            .iter()
            .filter(|s| s.raw_size != 0)
            .map(|s| u64::from(s.raw_pointer) + super::map::page_up(u64::from(s.raw_size)))
            .fold(of_headers.max(headers as u64), u64::max);
        Some(Extent {
            headers,
            image: usize::try_from(image).map_or(len, |image| image.min(len)),
        })
    }
}

/// How far into a PE its structure reaches, from its headers alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// End of the section table.
    pub headers: usize,
    /// End of the image: the headers, `SizeOfHeaders`, and the raw data of
    /// every section with the padding after it that an address of the
    /// section maps to (a page at most), at most the object. The certificate
    /// table, the debug records and whatever else follows is the overlay.
    pub image: usize,
}
