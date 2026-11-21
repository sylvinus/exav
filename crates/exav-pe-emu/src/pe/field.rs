//! Where the fields of the headers are, so that the readers and the code that
//! writes headers (the emulator's dump, the rebuilders) name each offset once.
//! Offsets are from the start of the structure they belong to.

/// The DOS header the reader looks at, and where it keeps `e_lfanew`.
pub const DOS_SIZE: usize = 0x40;
pub const DOS_E_LFANEW: usize = 0x3c;

/// From the PE signature: the signature, then the COFF header, which ends
/// where the optional header starts.
pub const COFF_MACHINE: usize = 4;
pub const COFF_SECTIONS: usize = 6;
pub const COFF_TIMESTAMP: usize = 8;
pub const COFF_SYMBOL_TABLE: usize = 12;
pub const COFF_SYMBOLS: usize = 16;
pub const COFF_OPTIONAL_SIZE: usize = 20;
pub const COFF_CHARACTERISTICS: usize = 22;
pub const COFF_END: usize = 24;

/// `IMAGE_FILE_DLL`, in the COFF characteristics.
pub const CHARACTERISTICS_DLL: u16 = 0x2000;

/// From the start of the optional header; those that are the same in PE32 and
/// PE32+.
pub const OPT_ENTRY: usize = 16;
pub const OPT_SECTION_ALIGNMENT: usize = 32;
pub const OPT_FILE_ALIGNMENT: usize = 36;
pub const OPT_SIZE_OF_IMAGE: usize = 56;
pub const OPT_SIZE_OF_HEADERS: usize = 60;
pub const OPT_CHECKSUM: usize = 64;
/// The table of data directories, in a PE32 and in a PE32+.
pub const OPT32_DIRECTORIES: usize = 96;
pub const OPT64_DIRECTORIES: usize = 112;
/// `NumberOfRvaAndSizes` of a PE32.
pub const OPT32_DIRECTORY_COUNT: usize = 92;
/// `ImageBase` of a PE32.
pub const OPT32_IMAGE_BASE: usize = 28;

/// The data directories by index.
pub const DIRECTORY_EXPORT: usize = 0;
pub const DIRECTORY_IMPORT: usize = 1;
pub const DIRECTORY_RESOURCE: usize = 2;
pub const DIRECTORY_CERTIFICATE: usize = 4;
pub const DIRECTORY_TLS: usize = 9;
pub const DIRECTORY_CLR: usize = 14;

/// A section header and its fields.
pub const SECTION_SIZE: usize = 40;
pub const SECTION_VIRTUAL_SIZE: usize = 8;
pub const SECTION_VIRTUAL_ADDRESS: usize = 12;
pub const SECTION_RAW_SIZE: usize = 16;
pub const SECTION_RAW_POINTER: usize = 20;
