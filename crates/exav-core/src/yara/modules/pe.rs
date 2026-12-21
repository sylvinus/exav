//! The `pe` module, backed by exav's own PE reader (`exav_pe_emu::pe`).
//!
//! Portions derived from yara-x (BSD-3-Clause), see LICENSE-YARA-X. Field
//! semantics (e.g. `entry_point` being a *file offset*, `number_of_imports`
//! counting DLLs, the `rva_to_offset` algorithm, and the imphash construction)
//! are ported from yara-x's `lib/src/modules/pe/`.
//!
//! Only the fields and functions listed in [`validate_access`] / [`resolve_func`]
//! are implemented; any other `pe.*` field or function is an explicit compile
//! error so that coverage gaps are visible rather than silently undefined.

use std::rc::Rc;

use exav_pe_emu::pe::{self as reader, Pe, Reading, RvaMap};

use super::{Copies, FieldName, FuncId, ModuleKind};
use crate::pe::ImportsExt as _;
use crate::yara::error::{Error, Result};
use crate::yara::ir::{Fields, Value};

/// Extra parsed PE state needed by functions (imphash / imports / exports /
/// section_index). Grouped by DLL, preserving parse order.
pub(crate) struct PeExtra {
    is_pe: bool,
    /// One entry per imported DLL, in first-seen order: (dll_name, functions).
    imports: Vec<(String, Vec<ImpFunc>)>,
    exports: Vec<ExpFunc>,
    section_names: Vec<Vec<u8>>,
    /// A table (the imports first) that could not be read, so its values are
    /// those of a PE without one, or for an import table with a descriptor
    /// that could not be read, those of the others: its name and why.
    unread: Option<(&'static str, crate::pe::Unread)>,
    /// `unread`, leaving out a table (`Malformed` only) that the Windows loader
    /// could not read either, from the bytes this was built from.
    unread_past_loader: Option<(&'static str, crate::pe::Unread)>,
    /// Whether `unread` is only because the import directory starts at or past
    /// the end of the bytes: the table is not in them.
    absent: bool,
}

impl PeExtra {
    pub(crate) fn unread(&self) -> Option<(&'static str, crate::pe::Unread)> {
        self.unread
    }

    pub(crate) fn unread_past_loader(&self) -> Option<(&'static str, crate::pe::Unread)> {
        self.unread_past_loader
    }

    pub(crate) fn absent(&self) -> bool {
        self.absent
    }
}

struct ImpFunc {
    /// The name yara-x lists: for an import by ordinal, the one its library's
    /// table gives, or `ord` and the ordinal.
    name: String,
    /// Set for an import by ordinal.
    ordinal: Option<u16>,
}

struct ExpFunc {
    name: Option<String>,
    ordinal: u32,
}

// ---------------------------------------------------------------------------
// Building the module value tree
// ---------------------------------------------------------------------------

/// Parses `data` and returns the `pe` root value plus the extra state used by
/// PE functions. For non-PE inputs the root is `{ is_pe: false }`. The names
/// copied out of the import and export tables are charged to `copies`, and
/// are cut where it runs out; the tables are parsed only if their memory fits
/// what is left of it. A table that cannot be read has the values of a PE
/// without one, and [`PeExtra::unread`] says so.
pub(crate) fn build(data: &[u8], copies: &Copies) -> (Value, PeExtra) {
    let room = copies.room();
    match crate::pe::yara_tables(data, room) {
        Some(pe) => build_pe(data, &pe, &pe.exports(data, room), copies),
        None => {
            let mut f = Fields::new();
            f.insert("is_pe".into(), Value::Bool(false));
            (
                Value::Struct(Rc::new(f)),
                PeExtra {
                    is_pe: false,
                    imports: Vec::new(),
                    exports: Vec::new(),
                    section_names: Vec::new(),
                    unread: None,
                    unread_past_loader: None,
                    absent: false,
                },
            )
        }
    }
}

fn build_pe(
    data: &[u8],
    pe: &crate::pe::Tables,
    exported: &std::result::Result<Vec<crate::pe::Export>, crate::pe::Unread>,
    copies: &Copies,
) -> (Value, PeExtra) {
    let mut f = Fields::new();
    let ins = |f: &mut Fields, k: &str, v: i64| {
        f.insert(k.into(), Value::Int(v));
    };

    f.insert("is_pe".into(), Value::Bool(true));
    ins(&mut f, "machine", pe.pe.machine as i64);
    ins(&mut f, "characteristics", pe.pe.characteristics as i64);
    ins(&mut f, "timestamp", pe.pe.timestamp as i64);
    ins(&mut f, "pointer_to_symbol_table", pe.pe.symbol_table as i64);
    ins(&mut f, "number_of_symbols", pe.pe.symbol_count as i64);
    ins(
        &mut f,
        "size_of_optional_header",
        pe.pe.optional_size as i64,
    );
    // yara-x reads the first 96 section headers, and reports the *actual*
    // number it parsed.
    let parsed = &pe.pe.sections[..pe.pe.sections.len().min(reader::LOADER_MAX_SECTIONS)];
    ins(&mut f, "number_of_sections", parsed.len() as i64);

    // Section array + collect raw names for section_index().
    let mut sections = Vec::with_capacity(parsed.len());
    let mut section_names = Vec::with_capacity(parsed.len());
    // Whether a `full_name` depends on bytes the object may have past `data`.
    let mut names_cut = false;
    for s in parsed {
        let name = trim_name(&s.name);
        section_names.push(name.to_vec());
        let mut sf = Fields::new();
        sf.insert("name".into(), Value::Str(name.to_vec()));
        let (full, cut, _) = copied_full_name(
            &s.name,
            (pe.pe.symbol_table, pe.pe.symbol_count),
            data,
            copies,
        );
        names_cut |= cut;
        if let Some(full) = full {
            sf.insert("full_name".into(), Value::Str(full.to_vec()));
        }
        ins(&mut sf, "virtual_address", s.virtual_address as i64);
        ins(&mut sf, "virtual_size", s.virtual_size as i64);
        ins(&mut sf, "raw_data_size", s.raw_size as i64);
        ins(&mut sf, "raw_data_offset", s.raw_pointer as i64);
        ins(&mut sf, "characteristics", s.characteristics as i64);
        ins(
            &mut sf,
            "pointer_to_relocations",
            s.relocations_pointer as i64,
        );
        ins(
            &mut sf,
            "pointer_to_line_numbers",
            s.line_numbers_pointer as i64,
        );
        ins(&mut sf, "number_of_relocations", s.relocations as i64);
        ins(&mut sf, "number_of_line_numbers", s.line_numbers as i64);
        sections.push(Value::Struct(Rc::new(sf)));
    }
    f.insert("sections".into(), Value::Array(Rc::new(sections)));

    if let Some(opt) = &pe.pe.optional {
        ins(&mut f, "opthdr_magic", opt.magic as i64);
        ins(&mut f, "entry_point_raw", opt.entry_point as i64);
        if let Some(off) = pe.yarax.offset(opt.entry_point) {
            ins(&mut f, "entry_point", off as i64);
        }
        ins(&mut f, "base_of_code", opt.base_of_code as i64);
        ins(&mut f, "size_of_code", opt.size_of_code as i64);
        ins(&mut f, "image_base", opt.image_base as i64);
        ins(&mut f, "subsystem", opt.subsystem as i64);
        ins(
            &mut f,
            "dll_characteristics",
            opt.dll_characteristics as i64,
        );
        ins(&mut f, "checksum", opt.checksum as i64);
        ins(&mut f, "size_of_image", opt.size_of_image as i64);
        ins(&mut f, "size_of_headers", opt.size_of_headers as i64);
        ins(&mut f, "section_alignment", opt.section_alignment as i64);
        ins(&mut f, "file_alignment", opt.file_alignment as i64);

        f.insert(
            "linker_version".into(),
            version(opt.linker.0 as i64, opt.linker.1 as i64),
        );
        f.insert(
            "os_version".into(),
            version(opt.os_version.0 as i64, opt.os_version.1 as i64),
        );
        f.insert(
            "image_version".into(),
            version(opt.image_version.0 as i64, opt.image_version.1 as i64),
        );
        f.insert(
            "subsystem_version".into(),
            version(
                opt.subsystem_version.0 as i64,
                opt.subsystem_version.1 as i64,
            ),
        );
    }

    // The libraries and functions as yara-x lists them (see
    // `Imports::listed`), a descriptor each: two that name one library are two
    // imports. A name that many thunks refer to is copied for each, so each
    // copy is charged.
    let mut imports: Vec<(String, Vec<ImpFunc>)> = Vec::new();
    let mut in_library = None;
    for import in pe.listed().iter().flat_map(|table| table.listed()) {
        let first = in_library != Some(import.library.index);
        let charged =
            (!first || copies.take(import.library_name.len())) && copies.take(import.name.len());
        if !charged {
            break;
        }
        in_library = Some(import.library.index);
        let function = ImpFunc {
            name: import.name.into_owned(),
            ordinal: import.ordinal,
        };
        match imports.last_mut() {
            Some((_, functions)) if !first => functions.push(function),
            _ => imports.push((import.library_name.to_owned(), vec![function])),
        }
    }
    // Found here, once, whichever function a rule calls.
    if pe
        .listed()
        .as_ref()
        .is_ok_and(|table| table.listed_past_bounds())
    {
        copies.parity_cut(ModuleKind::Pe, crate::pe::IMPORTS_BOUND);
    }
    let num_imported_functions: usize = imports.iter().map(|(_, fns)| fns.len()).sum();
    ins(&mut f, "number_of_imports", imports.len() as i64);
    ins(
        &mut f,
        "number_of_imported_functions",
        num_imported_functions as i64,
    );

    let mut exports = Vec::new();
    let listed = exported.as_deref().unwrap_or_default();
    for exp in listed {
        if !copies.take(exp.name.map_or(0, str::len)) {
            break;
        }
        exports.push(ExpFunc {
            name: exp.name.map(|n| n.to_string()),
            ordinal: exp.ordinal,
        });
    }
    ins(&mut f, "number_of_exports", listed.len() as i64);

    let imports_unread = pe
        .listed()
        .as_ref()
        .err()
        .copied()
        .or_else(|| {
            pe.listed()
                .as_ref()
                .is_ok_and(|imports| imports.fault)
                .then_some(crate::pe::Unread::Malformed)
        })
        .map(|why| ("import", why));
    let exports_unread = exported.as_ref().err().map(|&why| ("export", why));
    // The same, but not a table the Windows loader could not read either (read
    // from the whole object only): what yara-x lists is then what the program
    // sees.
    let room = copies.room();
    let past_loader = |unread: Option<(&'static str, crate::pe::Unread)>, agrees: bool| {
        unread.filter(|&(_, why)| why != crate::pe::Unread::Malformed || !agrees)
    };
    let extra = PeExtra {
        is_pe: true,
        imports,
        exports,
        section_names,
        unread: imports_unread.or(exports_unread).or_else(|| {
            // The string table is not read by the Windows loader, so it
            // is no `unread_past_loader`: only an image of the object lacks it.
            names_cut.then_some(("COFF string table", crate::pe::Unread::Malformed))
        }),
        unread_past_loader: past_loader(
            imports_unread,
            imports_unread.is_some() && pe.loader_reads_no_more_imports(data, room),
        )
        .or_else(|| {
            past_loader(
                exports_unread,
                exports_unread.is_some() && pe.loader_reads_no_more_exports(data, room),
            )
        }),
        absent: pe
            .listed()
            .as_ref()
            .is_ok_and(|imports| imports.fault && imports.past_end)
            && exported.is_ok(),
    };
    (Value::Struct(Rc::new(f)), extra)
}

fn version(major: i64, minor: i64) -> Value {
    let mut v = Fields::new();
    v.insert("major".into(), Value::Int(major));
    v.insert("minor".into(), Value::Int(minor));
    Value::Struct(Rc::new(v))
}

/// An 8-byte section name without its trailing NULs, as yara-x gives it: a NUL
/// inside the name stays.
fn trim_name(raw: &[u8; 8]) -> &[u8] {
    &raw[..raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)]
}

/// The size of a COFF symbol table entry; the string table follows the last.
const SYMBOL_SIZE: u64 = 18;

/// The longest `full_name` of a section that yara-x 1.25 gives, in bytes. A
/// name that goes on past it marks the scan incomplete
/// ([`Copies::parity_cut`]).
const MAX_FULL_NAME_LEN: usize = 1024;
const FULL_NAME_BOUND: &str = "a section's full name past 1,024 bytes";

/// The `full_name` of a section, as yara-x gives it: the name without its
/// trailing NULs, unless it is `/` and a decimal number (`+` allowed, as
/// `u32::from_str` takes it) of at least 4. The number is then an offset into
/// the string table, which starts at `symbol_table + symbols * 18` and begins
/// with its own size. The name is the string there up to a NUL, the end of the
/// table (when its size is 4 or more), or the end of `data`, and the offset
/// can be at most the end of the table. A `symbol_table` of 0, an offset that
/// is past the table, or a table that `data` does not hold keep the name.
/// A name is cut at [`MAX_FULL_NAME_LEN`] bytes, as yara-x reads no more.
///
/// `max` bounds how much of a long name is looked at: one longer is returned
/// as `max + 1` bytes, if the cut above does not come first. The first flag
/// says the result depends on where `data` ends, which is not where the
/// object does when `data` is an image of it. The second says the name goes
/// on past [`MAX_FULL_NAME_LEN`] bytes and was cut there.
fn full_name<'a>(
    raw: &'a [u8; 8],
    (symbol_table, symbols): (u32, u32),
    data: &'a [u8],
    max: usize,
) -> (&'a [u8], bool, bool) {
    let name = trim_name(raw);
    let Some(offset) = name
        .strip_prefix(b"/")
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| digits.parse::<u32>().ok())
    else {
        return (name, false, false);
    };
    if symbol_table == 0 || offset < 4 {
        return (name, false, false);
    }
    let start = u64::from(symbol_table) + u64::from(symbols) * SYMBOL_SIZE;
    let held = data.len() as u64;
    if start.saturating_add(4) > held {
        return (name, true, false);
    }
    let start = start as usize;
    let size = u32::from_le_bytes([
        data[start],
        data[start + 1],
        data[start + 2],
        data[start + 3],
    ]);
    let after = data.len() - start;
    // A size under 4 cannot be the table's own: yara-x then reads to the end.
    let ends_at_size = size >= 4 && size as usize <= after;
    let end = if size >= 4 {
        (size as usize).min(after)
    } else {
        after
    };
    if offset as usize > end {
        return (name, !ends_at_size, false);
    }
    let table = &data[start + offset as usize..start + end];
    let look = max.min(MAX_FULL_NAME_LEN).saturating_add(1);
    let seen = &table[..table.len().min(look)];
    match seen.iter().position(|&b| b == 0) {
        Some(nul) => (&seen[..nul], false, false),
        None if seen.len() > MAX_FULL_NAME_LEN => (&seen[..MAX_FULL_NAME_LEN], false, true),
        None => (seen, !ends_at_size, false),
    }
}

/// [`full_name`] of a section, copied. A name of the string table is copied for
/// each section that points at it, and a name longer than the raw one needs
/// room in `copies`; when it does not fit the value is `None`. Of a name, no
/// more is looked at than the copies can still give, and a name as long as the
/// raw one needs no copy and is always looked at. The last number is how many
/// bytes of the name were looked at, at most.
fn copied_full_name<'a>(
    raw: &'a [u8; 8],
    symbols: (u32, u32),
    data: &'a [u8],
    copies: &Copies,
) -> (Option<&'a [u8]>, bool, usize) {
    // Once a copy is refused none is given, whatever `room` says.
    let max = if copies.cut() {
        raw.len()
    } else {
        copies.room().max(raw.len())
    };
    let (full, cut, past_bound) = full_name(raw, symbols, data, max);
    if past_bound {
        copies.parity_cut(ModuleKind::Pe, FULL_NAME_BOUND);
    }
    let copied = (full.len() <= raw.len() || copies.take(full.len())).then_some(full);
    (copied, cut, full.len())
}

/// Computes the PE entry-point *file offset* (used by the `entrypoint` keyword
/// and the `pe.entry_point` field). Undefined for non-PE inputs.
///
/// This does not delegate to `crate::pe::layout(...).entry`, which maps as
/// clamscan does: the two differ on packed and malformed PEs, where the yara-x
/// differential must stay identical to yara-x.
///
/// - A header-resident EP (`rva < lowest section RVA`) is defined here as `rva`
///   itself; `layout()` has it below the end of the headers as clamscan maps
///   them.
/// - yara-x rounds the section raw pointer down to `min(file_alignment, 0x200)`
///   and (when `section_alignment >= 0x1000`) to `0x200`; `layout()` rounds
///   as clamscan does.
/// - The undefined boundary here is `size_of_raw_data`, vs `layout()`'s
///   `max(virtual_size, size_of_raw_data)`, and the section that starts last
///   of those that hold the address wins here, the last that has raw data there.
pub(crate) fn entry_point_offset(data: &[u8]) -> Option<i64> {
    let pe = Pe::parse(data)?;
    let opt = pe.optional.as_ref()?;
    let off = RvaMap::new(&pe, Reading::YaraX).offset(opt.entry_point)?;
    Some(off as i64)
}

// ---------------------------------------------------------------------------
// Function dispatch
// ---------------------------------------------------------------------------

pub(crate) fn call(func: FuncId, extra: Option<&PeExtra>, args: &[Value]) -> Option<Value> {
    let extra = extra?;
    match func {
        FuncId::PeImphash => imphash(extra),
        FuncId::PeImportsDll => {
            let dll = args[0].as_bytes()?;
            let count: i64 = extra
                .imports
                .iter()
                .filter(|(d, _)| d.as_bytes().eq_ignore_ascii_case(dll))
                .map(|(_, fns)| fns.len() as i64)
                .sum();
            Some(Value::Int(count))
        }
        FuncId::PeImportsFunc => {
            let dll = args[0].as_bytes()?;
            let fname = args[1].as_bytes()?;
            let found = extra
                .imports
                .iter()
                .filter(|(d, _)| d.as_bytes().eq_ignore_ascii_case(dll))
                .flat_map(|(_, fns)| fns.iter())
                .any(|fun| fun.name.as_bytes().eq_ignore_ascii_case(fname));
            Some(Value::Bool(found))
        }
        FuncId::PeImportsOrdinal => {
            let dll = args[0].as_bytes()?;
            let ordinal = args[1].to_i64()?;
            // 1 or 0, as libyara (yara-x gives a boolean): only an import by
            // ordinal has an ordinal.
            let found = extra
                .imports
                .iter()
                .filter(|(d, _)| d.as_bytes().eq_ignore_ascii_case(dll))
                .flat_map(|(_, fns)| fns.iter())
                .any(|fun| fun.ordinal.is_some_and(|o| i64::from(o) == ordinal));
            Some(Value::Int(i64::from(found)))
        }
        FuncId::PeExportsFunc => {
            let fname = args[0].as_bytes()?;
            let found = extra.exports.iter().any(|e| {
                e.name
                    .as_ref()
                    .is_some_and(|n| n.as_bytes().eq_ignore_ascii_case(fname))
            });
            Some(Value::Bool(found))
        }
        FuncId::PeExportsOrdinal => {
            let ordinal = args[0].to_i64()?;
            let found = extra.exports.iter().any(|e| e.ordinal as i64 == ordinal);
            Some(Value::Bool(found))
        }
        FuncId::PeSectionIndexName => {
            let name = args[0].as_bytes()?;
            extra
                .section_names
                .iter()
                .position(|n| n == name)
                .map(|i| Value::Int(i as i64))
        }
        _ => unreachable!("non-pe FuncId dispatched to pe::call"),
    }
}

/// The import hash, [`crate::pe::ImpHash`] of the imports listed: the same
/// value the `imphash:` lines of a `.fdb` file are matched with. A PE with no
/// import has the hash of the empty string, as in yara-x.
fn imphash(extra: &PeExtra) -> Option<Value> {
    if !extra.is_pe {
        return None;
    }
    let mut hash = crate::pe::ImpHash::new();
    for (dll, fns) in &extra.imports {
        for fun in fns {
            hash.add(dll, &fun.name);
        }
    }
    Some(Value::Str(hash.finish().into_bytes()))
}

// ---------------------------------------------------------------------------
// Compile-time schema validation
// ---------------------------------------------------------------------------

/// Node types encountered while walking a `pe.*` field-access chain. Exposed to
/// the compiler so it can type loop/`with` variables bound to `pe` sub-values
/// (e.g. `for any s in pe.sections : (s.name == ".text")`).
#[derive(Clone, Copy)]
pub(crate) enum Node {
    Root,
    Version,
    SectionsArray,
    Section,
    Scalar,
}

impl Node {
    /// The starting node for a `pe.*` chain.
    pub(crate) fn root() -> Node {
        Node::Root
    }

    /// A scalar node cannot be navigated further; it can be used as a value.
    pub(crate) fn is_scalar(self) -> bool {
        matches!(self, Node::Scalar)
    }

    /// Navigates `.field`, returning the resulting node or a compile error for
    /// an unknown/unsupported field.
    pub(crate) fn field(self, name: &str) -> Result<Node> {
        Ok(match self {
            Node::Root => root_field(name)?,
            Node::Version => {
                if name == "major" || name == "minor" {
                    Node::Scalar
                } else {
                    return Err(unsupported(name));
                }
            }
            Node::Section => {
                if SECTION_FIELDS.contains(&name) {
                    Node::Scalar
                } else {
                    return Err(unsupported(name));
                }
            }
            Node::SectionsArray | Node::Scalar => return Err(unsupported(name)),
        })
    }

    /// Navigates `[…]` (array index / map key), returning the element node.
    pub(crate) fn index(self) -> Result<Node> {
        match self {
            Node::SectionsArray => Ok(Node::Section),
            _ => Err(Error::new("cannot index this pe field (not an array/map)")),
        }
    }

    /// If this node is an array/map, returns `(element node, number of loop
    /// variables)` — 1 for an array, 2 for a map. `pe.sections` is the only
    /// iterable exposed today.
    pub(crate) fn iterable(self) -> Option<(Node, usize)> {
        match self {
            Node::SectionsArray => Some((Node::Section, 1)),
            _ => None,
        }
    }
}

/// Validates a `pe` field-access chain, rejecting unknown/unsupported fields.
pub(crate) fn validate_access(path: &[FieldName]) -> Result<()> {
    let mut node = Node::Root;
    for seg in path {
        node = match seg {
            FieldName::Field(name) => node.field(name)?,
            FieldName::Index => node.index()?,
        };
    }
    Ok(())
}

fn root_field(name: &str) -> Result<Node> {
    if ROOT_SCALARS.contains(&name) {
        Ok(Node::Scalar)
    } else if matches!(
        name,
        "os_version" | "subsystem_version" | "image_version" | "linker_version"
    ) {
        Ok(Node::Version)
    } else if name == "sections" {
        Ok(Node::SectionsArray)
    } else {
        Err(unsupported(name))
    }
}

fn unsupported(field: &str) -> Error {
    Error::new(format!("unsupported pe field: {field}"))
}

const ROOT_SCALARS: &[&str] = &[
    "is_pe",
    "machine",
    "number_of_sections",
    "characteristics",
    "dll_characteristics",
    "subsystem",
    "entry_point",
    "entry_point_raw",
    "image_base",
    "timestamp",
    "checksum",
    "opthdr_magic",
    "base_of_code",
    "size_of_code",
    "size_of_image",
    "size_of_headers",
    "size_of_optional_header",
    "section_alignment",
    "file_alignment",
    "pointer_to_symbol_table",
    "number_of_symbols",
    "number_of_imports",
    "number_of_imported_functions",
    "number_of_exports",
];

const SECTION_FIELDS: &[&str] = &[
    "name",
    "full_name",
    "virtual_address",
    "virtual_size",
    "raw_data_size",
    "raw_data_offset",
    "characteristics",
    "pointer_to_relocations",
    "pointer_to_line_numbers",
    "number_of_relocations",
    "number_of_line_numbers",
];

// ---------------------------------------------------------------------------
// Enum constants (accessed as `pe.<NAME>`; yara-x inlines these into the
// module namespace).
// ---------------------------------------------------------------------------

pub(crate) fn constant(name: &str) -> Option<i64> {
    Some(match name {
        // Machine
        "MACHINE_UNKNOWN" => 0x0000,
        "MACHINE_TARGET_HOST" => 0x0001,
        "MACHINE_ALPHA" => 0x0184,
        "MACHINE_ALPHA64" | "MACHINE_AXP64" => 0x0284,
        "MACHINE_AM33" => 0x01d3,
        "MACHINE_AMD64" => 0x8664,
        "MACHINE_ARM" => 0x01c0,
        "MACHINE_ARM64" => 0xaa64,
        "MACHINE_ARM64EC" => 0xa641,
        "MACHINE_ARM64X" => 0xa64e,
        "MACHINE_ARMNT" => 0x01c4,
        "MACHINE_CEE" => 0xc0ee,
        "MACHINE_CEF" => 0x0cef,
        "MACHINE_EBC" => 0x0ebc,
        "MACHINE_I386" => 0x014c,
        "MACHINE_IA64" => 0x0200,
        "MACHINE_LOONGARCH32" => 0x6232,
        "MACHINE_LOONGARCH64" => 0x6264,
        "MACHINE_M32R" => 0x9041,
        "MACHINE_MIPS16" => 0x0266,
        "MACHINE_MIPSFPU" => 0x0366,
        "MACHINE_MIPSFPU16" => 0x0466,
        "MACHINE_POWERPC" => 0x01f0,
        "MACHINE_POWERPCFP" => 0x01f1,
        "MACHINE_R10000" => 0x0168,
        "MACHINE_R3000" => 0x0162,
        "MACHINE_R3000BE" => 0x0160,
        "MACHINE_R4000" => 0x0166,
        "MACHINE_RISCV128" => 0x5128,
        "MACHINE_RISCV32" => 0x5032,
        "MACHINE_RISCV64" => 0x5064,
        "MACHINE_SH3" => 0x01a2,
        "MACHINE_SH3DSP" => 0x01a3,
        "MACHINE_SH3E" => 0x01a4,
        "MACHINE_SH4" => 0x01a6,
        "MACHINE_SH5" => 0x01a8,
        "MACHINE_THUMB" => 0x01c2,
        "MACHINE_TRICORE" => 0x0520,
        "MACHINE_WCEMIPSV2" => 0x0169,
        // Subsystem
        "SUBSYSTEM_UNKNOWN" => 0,
        "SUBSYSTEM_NATIVE" => 1,
        "SUBSYSTEM_WINDOWS_GUI" => 2,
        "SUBSYSTEM_WINDOWS_CUI" => 3,
        "SUBSYSTEM_OS2_CUI" => 5,
        "SUBSYSTEM_POSIX_CUI" => 7,
        "SUBSYSTEM_NATIVE_WINDOWS" => 8,
        "SUBSYSTEM_WINDOWS_CE_GUI" => 9,
        "SUBSYSTEM_EFI_APPLICATION" => 10,
        "SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER" => 11,
        "SUBSYSTEM_EFI_RUNTIME_DRIVER" => 12,
        "SUBSYSTEM_EFI_ROM_IMAGE" => 13,
        "SUBSYSTEM_XBOX" => 14,
        "SUBSYSTEM_WINDOWS_BOOT_APPLICATION" => 16,
        // Characteristics
        "RELOCS_STRIPPED" => 0x0001,
        "EXECUTABLE_IMAGE" => 0x0002,
        "LINE_NUMS_STRIPPED" => 0x0004,
        "LOCAL_SYMS_STRIPPED" => 0x0008,
        "AGGRESIVE_WS_TRIM" => 0x0010,
        "LARGE_ADDRESS_AWARE" => 0x0020,
        "BYTES_REVERSED_LO" => 0x0080,
        "MACHINE_32BIT" => 0x0100,
        "DEBUG_STRIPPED" => 0x0200,
        "REMOVABLE_RUN_FROM_SWAP" => 0x0400,
        "NET_RUN_FROM_SWAP" => 0x0800,
        "SYSTEM" => 0x1000,
        "DLL" => 0x2000,
        "UP_SYSTEM_ONLY" => 0x4000,
        "BYTES_REVERSED_HI" => 0x8000,
        // DllCharacteristics
        "HIGH_ENTROPY_VA" => 0x0020,
        "DYNAMIC_BASE" => 0x0040,
        "FORCE_INTEGRITY" => 0x0080,
        "NX_COMPAT" => 0x0100,
        "NO_ISOLATION" => 0x0200,
        "NO_SEH" => 0x0400,
        "NO_BIND" => 0x0800,
        "APPCONTAINER" => 0x1000,
        "WDM_DRIVER" => 0x2000,
        "GUARD_CF" => 0x4000,
        "TERMINAL_SERVER_AWARE" => 0x8000,
        // OptionalMagic
        "IMAGE_NT_OPTIONAL_HDR32_MAGIC" => 0x10b,
        "IMAGE_NT_OPTIONAL_HDR64_MAGIC" => 0x20b,
        "IMAGE_ROM_OPTIONAL_HDR_MAGIC" => 0x107,
        // ImportFlags
        "IMPORT_STANDARD" => 0x01,
        "IMPORT_DELAYED" => 0x02,
        "IMPORT_ANY" => 0x03,
        // SectionCharacteristics
        "SECTION_SCALE_INDEX" => 0x00000001,
        "SECTION_NO_PAD" => 0x00000008,
        "SECTION_CNT_CODE" => 0x00000020,
        "SECTION_CNT_INITIALIZED_DATA" => 0x00000040,
        "SECTION_CNT_UNINITIALIZED_DATA" => 0x00000080,
        "SECTION_LNK_OTHER" => 0x00000100,
        "SECTION_LNK_INFO" => 0x00000200,
        "SECTION_LNK_REMOVE" => 0x00000800,
        "SECTION_LNK_COMDAT" => 0x00001000,
        "SECTION_NO_DEFER_SPEC_EXC" => 0x00004000,
        "SECTION_GPREL" => 0x00008000,
        "SECTION_ALIGN_1BYTES" => 0x00100000,
        "SECTION_ALIGN_2BYTES" => 0x00200000,
        "SECTION_ALIGN_4BYTES" => 0x00300000,
        "SECTION_ALIGN_8BYTES" => 0x00400000,
        "SECTION_ALIGN_16BYTES" => 0x00500000,
        "SECTION_ALIGN_32BYTES" => 0x00600000,
        "SECTION_ALIGN_64BYTES" => 0x00700000,
        "SECTION_ALIGN_128BYTES" => 0x00800000,
        "SECTION_ALIGN_256BYTES" => 0x00900000,
        "SECTION_ALIGN_512BYTES" => 0x00a00000,
        "SECTION_ALIGN_1024BYTES" => 0x00b00000,
        "SECTION_ALIGN_2048BYTES" => 0x00c00000,
        "SECTION_ALIGN_4096BYTES" => 0x00d00000,
        "SECTION_ALIGN_8192BYTES" => 0x00e00000,
        "SECTION_ALIGN_MASK" => 0x00f00000,
        "SECTION_LNK_NRELOC_OVFL" => 0x01000000,
        "SECTION_MEM_DISCARDABLE" => 0x02000000,
        "SECTION_MEM_NOT_CACHED" => 0x04000000,
        "SECTION_MEM_NOT_PAGED" => 0x08000000,
        "SECTION_MEM_SHARED" => 0x10000000,
        "SECTION_MEM_EXECUTE" => 0x20000000,
        "SECTION_MEM_READ" => 0x40000000,
        "SECTION_MEM_WRITE" => 0x80000000u32 as i64,
        // Data directory indexes
        "IMAGE_DIRECTORY_ENTRY_EXPORT" => 0,
        "IMAGE_DIRECTORY_ENTRY_IMPORT" => 1,
        "IMAGE_DIRECTORY_ENTRY_RESOURCE" => 2,
        "IMAGE_DIRECTORY_ENTRY_EXCEPTION" => 3,
        "IMAGE_DIRECTORY_ENTRY_SECURITY" => 4,
        "IMAGE_DIRECTORY_ENTRY_BASERELOC" => 5,
        "IMAGE_DIRECTORY_ENTRY_DEBUG" => 6,
        "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE" | "IMAGE_DIRECTORY_ENTRY_COPYRIGHT" => 7,
        "IMAGE_DIRECTORY_ENTRY_GLOBALPTR" => 8,
        "IMAGE_DIRECTORY_ENTRY_TLS" => 9,
        "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG" => 10,
        "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT" => 11,
        "IMAGE_DIRECTORY_ENTRY_IAT" => 12,
        "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT" => 13,
        "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR" => 14,
        // Resource types
        "RESOURCE_TYPE_CURSOR" => 1,
        "RESOURCE_TYPE_BITMAP" => 2,
        "RESOURCE_TYPE_ICON" => 3,
        "RESOURCE_TYPE_MENU" => 4,
        "RESOURCE_TYPE_DIALOG" => 5,
        "RESOURCE_TYPE_STRING" => 6,
        "RESOURCE_TYPE_FONTDIR" => 7,
        "RESOURCE_TYPE_FONT" => 8,
        "RESOURCE_TYPE_ACCELERATOR" => 9,
        "RESOURCE_TYPE_RCDATA" => 10,
        "RESOURCE_TYPE_MESSAGETABLE" => 11,
        "RESOURCE_TYPE_GROUP_CURSOR" => 12,
        "RESOURCE_TYPE_GROUP_ICON" => 14,
        "RESOURCE_TYPE_VERSION" => 16,
        "RESOURCE_TYPE_DLGINCLUDE" => 17,
        "RESOURCE_TYPE_PLUGPLAY" => 19,
        "RESOURCE_TYPE_VXD" => 20,
        "RESOURCE_TYPE_ANICURSOR" => 21,
        "RESOURCE_TYPE_ANIICON" => 22,
        "RESOURCE_TYPE_HTML" => 23,
        "RESOURCE_TYPE_MANIFEST" => 24,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hand-crafted minimal but valid PE32 with one `.text` section importing
    /// `ExitProcess` from `kernel32.dll` (see tests/testdata/gen_pe.py notes in
    /// the difftest). Entry point RVA 0x1000 -> file offset 0x200.
    const PE: &[u8] = include_bytes!("../testdata/tiny_pe32.exe");

    fn t(cond: &str, data: &[u8]) -> bool {
        let src = format!("import \"pe\" rule r {{ condition: {cond} }}");
        let rules = crate::yara::compile(&src).expect("compile");
        rules.scan(data).matching_rules().len() == 1
    }

    #[test]
    fn header_fields() {
        assert!(t("pe.is_pe", PE));
        assert!(t("pe.machine == pe.MACHINE_I386", PE));
        assert!(t("pe.machine == 0x14c", PE));
        assert!(t("pe.number_of_sections == 1", PE));
        assert!(t("pe.characteristics == 0x102", PE));
        assert!(t("pe.characteristics & pe.EXECUTABLE_IMAGE != 0", PE));
        assert!(t("pe.subsystem == pe.SUBSYSTEM_WINDOWS_CUI", PE));
        assert!(t("pe.dll_characteristics == 0x8140", PE));
        assert!(t("pe.image_base == 0x400000", PE));
        assert!(t("pe.timestamp == 0x5A6B7C8D", PE));
        assert!(t("pe.opthdr_magic == pe.IMAGE_NT_OPTIONAL_HDR32_MAGIC", PE));
        assert!(t("pe.entry_point_raw == 0x1000", PE));
        assert!(t("pe.entry_point == 0x200", PE));
        assert!(t("pe.linker_version.major == 0", PE));
    }

    #[test]
    fn sections() {
        assert!(t("pe.sections[0].name == \".text\"", PE));
        assert!(t("pe.sections[0].virtual_address == 0x1000", PE));
        assert!(t("pe.sections[0].raw_data_offset == 0x200", PE));
        assert!(t("pe.sections[0].raw_data_size == 0x200", PE));
        assert!(t(
            "pe.sections[0].characteristics & pe.SECTION_MEM_EXECUTE != 0",
            PE
        ));
        // Out-of-bounds section index is undefined.
        assert!(t("not defined pe.sections[5].name", PE));
    }

    /// `PE` with its section named `name`, `symbols` zeroed symbol table
    /// entries at the end of the file, and `table` after them; the header says
    /// the symbol table is at `symbol_table`.
    fn pe_named(name: &[u8], symbol_table: u32, symbols: u32, table: &[u8]) -> Vec<u8> {
        let mut pe = PE.to_vec();
        pe[0x178..0x180].fill(0);
        pe[0x178..0x178 + name.len()].copy_from_slice(name);
        pe[0x8c..0x90].copy_from_slice(&symbol_table.to_le_bytes());
        pe[0x90..0x94].copy_from_slice(&symbols.to_le_bytes());
        pe.resize(pe.len() + symbols as usize * 18, 0);
        pe.extend(table);
        pe
    }

    /// A string table of `size` bytes as its first field says, then `strings`.
    fn string_table(size: u32, strings: &[u8]) -> Vec<u8> {
        [&size.to_le_bytes()[..], strings].concat()
    }

    const AFTER_PE: u32 = PE.len() as u32;

    /// A name that is `/` and a number is the offset of the section's name in
    /// the string table, which follows the symbol table.
    #[test]
    fn a_section_name_of_the_string_table_is_read_after_the_symbols() {
        let table = string_table(4 + 13, b"first\0second\0");
        let pe = pe_named(b"/4", AFTER_PE, 0, &table);
        assert!(t(r#"pe.sections[0].full_name == "first""#, &pe));
        assert!(t(r#"pe.sections[0].name == "/4""#, &pe));
        let pe = pe_named(b"/+10", AFTER_PE, 2, &table);
        assert!(t(r#"pe.sections[0].full_name == "second""#, &pe));
    }

    /// With no symbol table (a pointer of 0) there is no string table, and the
    /// name stays as it is, not read from the start of the file.
    #[test]
    fn a_section_name_is_kept_when_the_symbol_table_pointer_is_0() {
        let pe = pe_named(b"/4", 0, 0, &string_table(4 + 6, b"first\0"));
        assert!(t(r#"pe.sections[0].full_name == "/4""#, &pe));
    }

    /// An offset under 4 is in the size field of the table: the name stays.
    #[test]
    fn a_section_name_that_points_into_the_table_size_is_kept() {
        let table = string_table(4 + 6, b"first\0");
        for offset in ["/0", "/2", "/3"] {
            let pe = pe_named(offset.as_bytes(), AFTER_PE, 0, &table);
            let rule = format!(r#"pe.sections[0].full_name == "{offset}""#);
            assert!(t(&rule, &pe), "{offset}");
        }
    }

    /// A name stops at the end of the table that its size field gives, an
    /// offset at that end is an empty name and one past it keeps the name; a
    /// size under 4 gives no end.
    #[test]
    fn a_section_name_of_the_string_table_stops_at_its_size() {
        let strings = b"abcdefghij\0";
        for (size, name, full) in [
            (4 + 5, "/4", "abcde"),
            (4 + 5, "/9", ""),
            (4 + 5, "/10", "/10"),
            (3, "/4", "abcdefghij"),
        ] {
            let pe = pe_named(name.as_bytes(), AFTER_PE, 0, &string_table(size, strings));
            let rule = format!(r#"pe.sections[0].full_name == "{full}""#);
            assert!(t(&rule, &pe), "size {size}, {name}");
        }
    }

    /// A name is cut at 1,024 bytes, as yara-x reads no more: of a string of
    /// the table that a NUL ends past that, that the end of the table ends, or
    /// that its size ends.
    #[test]
    fn a_section_name_of_the_string_table_is_cut_at_1024_bytes() {
        let long = [b'n'; 3000];
        let rule = |len: usize| format!(r#"pe.sections[0].full_name == "{}""#, "n".repeat(len));
        for (what, strings, size) in [
            ("NUL past the cut", [&long[..], b"\0"].concat(), 4 + 3001),
            ("end of the file", long.to_vec(), 3),
            ("size of the table", long.to_vec(), 4 + 3000),
            ("cut by the size", long.to_vec(), 4 + 1500),
        ] {
            let pe = pe_named(b"/4", AFTER_PE, 0, &string_table(size, &strings));
            assert!(t(&rule(1024), &pe), "{what}");
        }
        // Up to 1,024 bytes the name is whole.
        for len in [1023, 1024] {
            let strings = [&long[..len], b"\0"].concat();
            let table = string_table(4 + strings.len() as u32, &strings);
            let pe = pe_named(b"/4", AFTER_PE, 0, &table);
            assert!(t(&rule(len), &pe), "{len} bytes");
        }
    }

    /// The reason the scan of `data` is marked incomplete when the rules
    /// import `pe`, and when they import another module only.
    fn marked(data: &[u8]) -> (Option<String>, Option<String>) {
        let scan = |rules: &str| crate::yara::modules::scan_cut(data, rules);
        (
            scan("import \"pe\"\nrule R { condition: pe.number_of_sections == 9999 }"),
            scan("import \"elf\"\nrule R { condition: elf.number_of_sections == 9999 }"),
        )
    }

    fn reason(bound: &str) -> Option<String> {
        Some(format!(
            "YARA module pe: {bound}, the bound yara-x keeps; what is past it is not seen by rules"
        ))
    }

    /// A name that goes on past 1,024 bytes marks the scan incomplete when a
    /// rule imports `pe`; one of exactly 1,024 bytes does not, whichever way
    /// it ends.
    #[test]
    fn a_section_name_past_1024_bytes_marks_the_scan_incomplete() {
        assert!(FULL_NAME_BOUND.contains("1,024") && MAX_FULL_NAME_LEN == 1024);
        let long = [b'n'; 1100];
        for (what, strings, size, marks) in [
            (
                "NUL after 1024",
                [&long[..1024], b"\0"].concat(),
                4 + 1025,
                false,
            ),
            ("table ends at 1024", long[..1024].to_vec(), 4 + 1024, false),
            ("file ends at 1024", long[..1024].to_vec(), 3, false),
            (
                "NUL after 1025",
                [&long[..1025], b"\0"].concat(),
                4 + 1026,
                true,
            ),
            ("table ends at 1025", long[..1025].to_vec(), 4 + 1025, true),
            ("file ends at 1100", long.to_vec(), 3, true),
        ] {
            let pe = pe_named(b"/4", AFTER_PE, 0, &string_table(size, &strings));
            let want = marks.then(|| reason(FULL_NAME_BOUND)).flatten();
            assert_eq!(marked(&pe), (want, None), "{what}");
        }
    }

    /// A name that the copies cannot give is the `Copies` cause, not this
    /// bound: nothing is recorded when less than 1,024 bytes are looked at.
    #[test]
    fn a_name_cut_by_the_copies_is_not_the_bound() {
        let mut data = vec![0u8; 8];
        data.extend(vec![b'x'; 3000]);
        for room in [100, 1023] {
            let copies = Copies::new(room);
            let _ = copied_full_name(b"/4\0\0\0\0\0\0", (4, 0), &data, &copies);
            assert_eq!(copies.parity(), None, "room {room}");
        }
        let copies = Copies::new(5000);
        let _ = copied_full_name(b"/4\0\0\0\0\0\0", (4, 0), &data, &copies);
        assert_eq!(copies.parity(), Some((ModuleKind::Pe, FULL_NAME_BOUND)));
    }

    /// 96 sections that all name one string of the table, with no NUL, 3/5 of
    /// what the copies can give: the first is copied, the second is the last
    /// that is charged for a look at the string, and from then on no name that
    /// is longer than a raw one can be copied and none is looked at past that
    /// length. The bytes looked at stay within the room, not 94 times it.
    #[test]
    fn a_long_name_is_looked_at_only_while_the_copies_can_give_it() {
        const ROOM: usize = 1000;
        let mut data = vec![0u8; 8];
        data.extend(vec![b'x'; ROOM / 5 * 3]);
        let copies = Copies::new(ROOM);
        let (mut looked, mut copied) = (0, 0);
        for _ in 0..96 {
            let (name, _, seen) = copied_full_name(b"/4\0\0\0\0\0\0", (4, 0), &data, &copies);
            looked += seen;
            copied += usize::from(name.is_some());
        }
        assert_eq!(copied, 1);
        assert!(looked <= ROOM + 1 + 94 * 9, "{looked} bytes looked at");
    }

    /// Once the copies are cut a name of a raw name's length is still given.
    #[test]
    fn a_short_name_is_given_when_the_copies_are_cut() {
        let mut data = vec![0u8; 8];
        data.extend(b"ab\0");
        let copies = Copies::new(0);
        assert!(!copies.take(1));
        let (name, _, _) = copied_full_name(b"/4\0\0\0\0\0\0", (4, 0), &data, &copies);
        assert_eq!(name, Some(&b"ab"[..]));
    }

    /// Only the trailing NULs of an eight-byte name are padding.
    #[test]
    fn a_section_name_keeps_a_nul_inside_it() {
        let pe = pe_named(b".te\0xt", AFTER_PE, 0, &[]);
        assert!(t(r#"pe.sections[0].name == ".te\x00xt""#, &pe));
        assert!(t(r#"pe.sections[0].full_name == ".te\x00xt""#, &pe));
        assert!(t(r#"pe.section_index(".te\x00xt") == 0"#, &pe));
    }

    /// A string of the table is copied for each section that names it: when
    /// the copies run out the value is undefined.
    #[test]
    fn a_section_name_that_does_not_fit_the_copy_limit_is_undefined() {
        let pe = pe_named(b"/4", AFTER_PE, 0, &string_table(4 + 21, &[b'x'; 20]));
        for (limit, defined) in [(20, true), (19, false)] {
            let copies = Copies::new(limit);
            let (root, _) = build(&pe, &copies);
            let Value::Struct(f) = root else { panic!() };
            let Some(Value::Array(sections)) = f.get("sections") else {
                panic!()
            };
            let Value::Struct(section) = &sections[0] else {
                panic!()
            };
            assert_eq!(section.contains_key("full_name"), defined, "limit {limit}");
        }
    }

    #[test]
    fn imports_and_exports() {
        assert!(t("pe.number_of_imports == 1", PE));
        assert!(t("pe.number_of_imported_functions == 1", PE));
        assert!(t("pe.number_of_exports == 0", PE));
        assert!(t("pe.imports(\"kernel32.dll\") == 1", PE));
        assert!(t("pe.imports(\"KERNEL32.DLL\") == 1", PE));
        assert!(t("pe.imports(\"kernel32.dll\", \"ExitProcess\")", PE));
        assert!(t("pe.imports(\"kernel32.dll\", \"exitprocess\")", PE));
        assert!(!t("pe.imports(\"kernel32.dll\", \"NoSuchFunc\")", PE));
        assert!(!t("pe.exports(\"ExitProcess\")", PE));
    }

    /// `PE` with an export directory in the free space of its headers: two
    /// functions from ordinal base 5, the second named `Func`.
    fn pe_exporting() -> Vec<u8> {
        let mut pe = PE.to_vec();
        let mut put = |at: usize, value: &[u8]| pe[at..at + value.len()].copy_from_slice(value);
        put(0xf8, &0x1a0u32.to_le_bytes()); // the export data directory
        put(0xfc, &40u32.to_le_bytes());
        put(0x1a0 + 16, &5u32.to_le_bytes()); // the ordinal base
        put(0x1a0 + 20, &2u32.to_le_bytes()); // functions
        put(0x1a0 + 24, &1u32.to_le_bytes()); // names
        put(0x1a0 + 28, &0x1c8u32.to_le_bytes()); // their addresses
        put(0x1a0 + 32, &0x1d0u32.to_le_bytes()); // the addresses of the names
        put(0x1a0 + 36, &0x1d4u32.to_le_bytes()); // and their ordinals
        put(0x1c8, &0x1000u32.to_le_bytes());
        put(0x1cc, &0x1004u32.to_le_bytes());
        put(0x1d0, &0x1d8u32.to_le_bytes());
        put(0x1d4, &1u16.to_le_bytes());
        put(0x1d8, b"Func\0");
        pe
    }

    #[test]
    fn exports_have_their_ordinal() {
        let pe = pe_exporting();
        assert!(t("pe.number_of_exports == 2", &pe));
        assert!(t("pe.exports(\"func\")", &pe));
        assert!(t("pe.exports(5)", &pe));
        assert!(t("pe.exports(6)", &pe));
        assert!(!t("pe.exports(0)", &pe));
        assert!(!t("pe.exports(7)", &pe));
    }

    #[test]
    fn imphash() {
        assert!(t(
            "pe.imphash() == \"f9ade0aa18f660a34a4fa23392e21838\"",
            PE
        ));
    }

    #[test]
    fn entrypoint_keyword() {
        assert!(t("entrypoint == 0x200", PE));
    }

    #[test]
    fn non_pe_is_undefined() {
        assert!(t("not pe.is_pe", b"not a pe file at all"));
        assert!(t("not defined pe.machine", b"not a pe file at all"));
        assert!(t("not defined pe.imphash()", b"not a pe file at all"));
        assert!(t("not defined entrypoint", b"not a pe file at all"));
    }
}
