//! YARA modules: per-scan structured values, integer/field access, and
//! function dispatch.
//!
//! The engine is self-contained: modules are implemented natively in-crate
//! rather than via the wasm module ABI that yara-x uses. Each imported module
//! parses the scanned bytes once per scan and produces a [`Value`] tree (see
//! [`crate::yara::ir::Value`]); rule conditions resolve field accesses against that
//! tree and dispatch function calls to native Rust implementations here.
//!
//! Portions derived from yara-x (BSD-3-Clause), see LICENSE-YARA-X.

use std::borrow::Cow;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::byte_source::ByteSource;
use crate::yara::PeBytes;
use crate::yara::error::{Error, Result};
use crate::yara::ir::{Cond, EvalCtx, Value};

pub(crate) mod dotnet;
pub(crate) mod elf;
pub(crate) mod elf_hashes;
pub(crate) mod hash;
pub(crate) mod math;
pub(crate) mod pe;
pub(crate) mod ranges;
pub(crate) mod stringmod;
pub(crate) mod timemod;

/// The modules the engine understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum ModuleKind {
    Math,
    Hash,
    StringMod,
    Time,
    Pe,
    Elf,
    DotNet,
}

impl ModuleKind {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "math" => ModuleKind::Math,
            "hash" => ModuleKind::Hash,
            "string" => ModuleKind::StringMod,
            "time" => ModuleKind::Time,
            "pe" => ModuleKind::Pe,
            "elf" => ModuleKind::Elf,
            "dotnet" => ModuleKind::DotNet,
            _ => return None,
        })
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            ModuleKind::Math => "math",
            ModuleKind::Hash => "hash",
            ModuleKind::StringMod => "string",
            ModuleKind::Time => "time",
            ModuleKind::Pe => "pe",
            ModuleKind::Elf => "elf",
            ModuleKind::DotNet => "dotnet",
        }
    }
}

/// The bytes that the module values copy out of the object: names, and the
/// entries of tables that many records can cover. A name that many
/// entries refer to (an import name that thousands of thunks point at, a
/// string of a table that thousands of rows index) is copied for each of
/// them, so a crafted object makes the copies many times its own size. They
/// are charged to a limit (`--max-object-bytes`), and from the first that
/// does not fit nothing more is copied.
pub(crate) struct Copies {
    left: std::cell::Cell<usize>,
    cut: std::cell::Cell<bool>,
    /// The first bound a module keeps to give the values yara-x gives, that
    /// left something out.
    parity: std::cell::Cell<Option<(ModuleKind, &'static str)>>,
}

impl Copies {
    pub(crate) fn new(limit: usize) -> Self {
        Copies {
            left: std::cell::Cell::new(limit),
            cut: std::cell::Cell::new(false),
            parity: std::cell::Cell::new(None),
        }
    }

    /// `module` left something out at a bound yara-x keeps; `what` names the
    /// bound and its value (`a symbol table past 200,000 entries`).
    pub(crate) fn parity_cut(&self, module: ModuleKind, what: &'static str) {
        if self.parity.get().is_none() {
            self.parity.set(Some((module, what)));
        }
    }

    /// The first bound recorded by [`Copies::parity_cut`].
    pub(crate) fn parity(&self) -> Option<(ModuleKind, &'static str)> {
        self.parity.get()
    }

    /// Whether `n` more bytes may be copied; if not, none may be, then or later.
    pub(crate) fn take(&self, n: usize) -> bool {
        if self.cut.get() {
            return false;
        }
        match self.left.get().checked_sub(n) {
            Some(left) => {
                self.left.set(left);
                true
            }
            None => {
                self.cut.set(true);
                false
            }
        }
    }

    /// Some copy was refused, so the values are not all of the object's.
    pub(crate) fn cut(&self) -> bool {
        self.cut.get()
    }

    /// The bytes that may still be copied.
    pub(crate) fn room(&self) -> usize {
        self.left.get()
    }
}

/// Why the values of a module are not all of the object's.
#[derive(Debug, PartialEq)]
pub(crate) struct Incomplete {
    /// The module, or `entrypoint` when only that keyword asked for the parse.
    module: &'static str,
    cause: Cause,
}

#[derive(Debug, PartialEq)]
enum Cause {
    /// The object is not held in memory and is past `--max-object-bytes`, so
    /// the parser got the part of it that holds the structure, or nothing.
    ObjectSize,
    /// The names and table entries the values copy out of the object came to
    /// more than `--max-object-bytes` ([`Copies`]).
    Copies,
    /// A table (`import` or `export`) that would take more than
    /// `--max-object-bytes` to parse.
    Table(&'static str),
    /// A table of the whole object does not parse, and the Windows loader
    /// reads it where the module cannot. The scan is marked unreadable, with
    /// its own reason.
    Malformed,
    /// A bound the module keeps so that its values are yara-x's, and the
    /// object went past it. The text names the bound and its value.
    Parity(&'static str),
}

impl Incomplete {
    /// The reason the search is incomplete. `None` when the scan has
    /// recorded another reason already (an unreadable object).
    pub(crate) fn reason(&self) -> Option<String> {
        let module = self.module;
        Some(match &self.cause {
            Cause::ObjectSize => {
                format!("YARA module {module}: the object is past --max-object-bytes")
            }
            Cause::Copies => format!(
                "YARA module {module}: the values copied out of the object (names, table \
                 entries) come to more than --max-object-bytes"
            ),
            Cause::Table(table) => format!(
                "YARA module {module}: the {table} table would take more than \
                 --max-object-bytes to parse"
            ),
            Cause::Parity(what) => format!(
                "YARA module {module}: {what}, the bound yara-x keeps; what is past it is \
                 not seen by rules"
            ),
            Cause::Malformed => return None,
        })
    }
}

// ---------------------------------------------------------------------------
// Per-scan module state
// ---------------------------------------------------------------------------

/// Holds each imported module's value tree plus a small amount of extra parsed
/// state (the PE import/export tables, needed by `pe.imphash()`/`pe.imports()`,
/// and the `entrypoint` file offset). Built once per scan.
pub(crate) struct ModuleCtx {
    roots: HashMap<ModuleKind, Value>,
    pub entry_point: Option<i64>,
    pe: Option<pe::PeExtra>,
    /// `elf.import_md5()` and `elf.telfhash()`, computed on the first call.
    elf_hashes: std::cell::OnceCell<elf_hashes::ElfHashes>,
    /// What the `hash` and `math` functions gave over a range of the object.
    ranges: ranges::Ranges,
}

impl ModuleCtx {
    /// Builds the module state for one scan. `imported` lists the modules the
    /// rule set imported; `need_entrypoint` is set when any rule uses the
    /// `entrypoint` keyword (which needs a PE parse even without `import "pe"`).
    ///
    /// The format parsers read the object in memory. One not held there is
    /// read whole when it is at most `materialize` bytes and starts with the
    /// magic of a format a module imported reads. A larger one gives
    /// each parser the part of it that holds its format's structure (a PE's
    /// image, [`crate::pe::image_in`]; an ELF's, [`crate::pe::elf_image_in`]),
    /// when that is at most `materialize` bytes. For a format whose part is
    /// longer, or cannot be found, it gets the value the parser gives when the
    /// object is not of its format, which is exact when the object does not
    /// start with that format's magic, and the build is otherwise incomplete
    /// ([`Incomplete`]).
    ///
    /// The values copy names out of the object, at most `materialize` bytes
    /// of them in all; the build is incomplete when it had to stop copying.
    /// It is incomplete too when the `pe` module could not read a table of the
    /// PE. If the parser had the whole object, that table is malformed, and the
    /// scan is marked unreadable rather than only incomplete: no limit makes it
    /// readable. A table the Windows loader could not read either is not
    /// unread: the module lists it as yara-x does (empty, or without the
    /// descriptors that do not read). `carved` says the object was cut out of
    /// a host at an offset.
    ///
    /// `pe_bytes`, when the caller has it, is where a PE's bytes come from
    /// in place of a read of `src`.
    pub(crate) fn build(
        src: &dyn ByteSource,
        imported: &[ModuleKind],
        need_entrypoint: bool,
        materialize: usize,
        carved: bool,
        pe_bytes: Option<PeBytes>,
    ) -> (Self, Option<Incomplete>) {
        let wants_pe = need_entrypoint
            || imported.contains(&ModuleKind::Pe)
            || imported.contains(&ModuleKind::DotNet);
        let wants_elf = imported.contains(&ModuleKind::Elf);
        let head = src.window(0, 4);
        let pe_head = wants_pe && head.starts_with(b"MZ");
        let elf_head = wants_elf && head.starts_with(b"\x7fELF");
        // A PE's bytes are the caller's to give when it holds them.
        let given = pe_bytes.filter(|_| pe_head).map(|bytes| bytes());
        // An object without the magic is read for neither: the parsers give
        // empty bytes the value they give it.
        let whole = if given.is_none() && (pe_head || elf_head) {
            src.materialize(materialize)
        } else {
            None
        };
        // The first cause found: the object, then a table, then the names.
        let mut cut: Option<Incomplete> = None;
        // The module that asked for a parse of the format (`entrypoint` when
        // none did).
        let reader = |kinds: &[ModuleKind]| {
            imported
                .iter()
                .find(|k| kinds.contains(k))
                .map_or("entrypoint", |k| k.label())
        };
        // A PE given as long as the object is all of it.
        let given_whole = given
            .as_ref()
            .is_some_and(|g| g.as_ref().is_some_and(|bytes| bytes.len() == src.len()));
        let (pe_data, elf_data) = match &whole {
            Some(data) => (Cow::Borrowed(&data[..]), Cow::Borrowed(&data[..])),
            None => {
                let none = || Some(Cow::Borrowed(&[][..]));
                let pe = match given {
                    Some(bytes) => bytes,
                    None if pe_head => crate::pe::image_in(src, materialize),
                    None => none(),
                };
                let elf = if elf_head {
                    crate::pe::elf_image_in(src, materialize)
                } else {
                    none()
                };
                if pe.is_none() {
                    cut = Some(Incomplete {
                        module: reader(&[ModuleKind::Pe, ModuleKind::DotNet]),
                        cause: Cause::ObjectSize,
                    });
                } else if elf.is_none() {
                    cut = Some(Incomplete {
                        module: ModuleKind::Elf.label(),
                        cause: Cause::ObjectSize,
                    });
                }
                (pe.unwrap_or_default(), elf.unwrap_or_default())
            }
        };
        let copies = Copies::new(materialize);
        let (ctx, copies_cut_in) =
            Self::build_from(&pe_data, &elf_data, imported, need_entrypoint, &copies);
        // A table that does not parse from an image may be fine in the object
        // it is cut from, and one too large to parse is a limit. Only a table
        // of the whole object that is malformed is unreadable, and not when
        // the Windows loader could not read it either.
        // An import table that starts past the end of a PE carved out of a
        // host is not in the PE's bytes: nothing was left unread.
        let absent = carved && ctx.pe.as_ref().is_some_and(pe::PeExtra::absent);
        let pe_cut = |cause| Incomplete {
            module: ModuleKind::Pe.label(),
            cause,
        };
        let whole_object = whole.is_some() || given_whole;
        let unread = ctx.pe.as_ref().and_then(|extra| {
            if whole_object {
                extra.unread_past_loader()
            } else {
                extra.unread()
            }
        });
        let table_cut = match unread {
            _ if absent => None,
            Some((table, crate::pe::Unread::Malformed)) if whole_object => {
                crate::engine::mark_unreadable(|| {
                    format!(
                        "the YARA pe module could not read the {table} table of the PE, which \
                         the Windows loader reads"
                    )
                });
                Some(pe_cut(Cause::Malformed))
            }
            // Cut from a larger object: the table may be fine in it.
            Some((_, crate::pe::Unread::Malformed)) => Some(pe_cut(Cause::ObjectSize)),
            Some((table, crate::pe::Unread::TooLarge)) => Some(pe_cut(Cause::Table(table))),
            None => None,
        };
        let copies_cut = copies_cut_in.map(|kind| Incomplete {
            module: kind.label(),
            cause: Cause::Copies,
        });
        let parity_cut = copies.parity().map(|(module, what)| Incomplete {
            module: module.label(),
            cause: Cause::Parity(what),
        });
        (ctx, cut.or(table_cut).or(copies_cut).or(parity_cut))
    }

    fn build_from(
        pe_data: &[u8],
        elf_data: &[u8],
        imported: &[ModuleKind],
        need_entrypoint: bool,
        copies: &Copies,
    ) -> (Self, Option<ModuleKind>) {
        let mut roots = HashMap::new();
        let mut pe_extra = None;
        // The first module whose values the copy limit cut.
        let mut cut_in = None;

        for &kind in imported {
            match kind {
                ModuleKind::Math => {
                    roots.insert(kind, math::root());
                }
                ModuleKind::Hash => {
                    roots.insert(kind, hash::root());
                }
                ModuleKind::StringMod => {
                    roots.insert(kind, stringmod::root());
                }
                ModuleKind::Time => {
                    roots.insert(kind, timemod::root());
                }
                ModuleKind::Pe => {
                    let (root, extra) = pe::build(pe_data, copies);
                    roots.insert(kind, root);
                    pe_extra = Some(extra);
                }
                ModuleKind::Elf => {
                    roots.insert(kind, elf::build(elf_data, copies));
                }
                ModuleKind::DotNet => {
                    roots.insert(kind, dotnet::build(pe_data, copies));
                }
            }
            if cut_in.is_none() && copies.cut() {
                cut_in = Some(kind);
            }
        }

        let entry_point = if need_entrypoint {
            pe::entry_point_offset(pe_data)
        } else {
            None
        };

        let ctx = ModuleCtx {
            roots,
            entry_point,
            pe: pe_extra,
            elf_hashes: std::cell::OnceCell::new(),
            ranges: ranges::Ranges::default(),
        };
        (ctx, cut_in)
    }

    /// An empty state (no modules), used when a rule set imports nothing.
    pub(crate) fn empty() -> Self {
        ModuleCtx {
            roots: HashMap::new(),
            entry_point: None,
            pe: None,
            elf_hashes: std::cell::OnceCell::new(),
            ranges: ranges::Ranges::default(),
        }
    }

    /// Give the functions over a range what a read of all of the object
    /// worked out.
    pub(crate) fn with_whole(mut self, whole: Option<ranges::Whole>) -> Self {
        self.ranges = ranges::Ranges::new(whole);
        self
    }

    pub(crate) fn ranges(&self) -> &ranges::Ranges {
        &self.ranges
    }

    pub(crate) fn elf_hashes(&self) -> &elf_hashes::ElfHashes {
        self.elf_hashes
            .get_or_init(|| elf_hashes::compute(self.roots.get(&ModuleKind::Elf)))
    }

    pub(crate) fn root(&self, kind: ModuleKind) -> Option<&Value> {
        self.roots.get(&kind)
    }

    pub(crate) fn pe_extra(&self) -> Option<&pe::PeExtra> {
        self.pe.as_ref()
    }
}

// ---------------------------------------------------------------------------
// Compile-time field-access resolution
// ---------------------------------------------------------------------------

/// The static type of an argument expression, used for overload resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgKind {
    Int,
    Float,
    Str,
    Other,
}

pub(crate) fn arg_kind(c: &Cond) -> ArgKind {
    match c {
        Cond::Int(_) => ArgKind::Int,
        Cond::Float(_) => ArgKind::Float,
        Cond::Str(_) => ArgKind::Str,
        _ => ArgKind::Other,
    }
}

/// If `name` (a single field of `module`) names a compile-time constant,
/// returns its folded value.
pub(crate) fn module_constant(module: ModuleKind, name: &str) -> Option<Value> {
    match module {
        ModuleKind::Math => match name {
            "MEAN_BYTES" => Some(Value::Float(127.5)),
            _ => None,
        },
        ModuleKind::Pe => pe::constant(name).map(Value::Int),
        ModuleKind::Elf => elf::constant(name).map(Value::Int),
        _ => None,
    }
}

/// Validates a module data field-access chain at compile time, rejecting
/// unknown/unsupported fields with a descriptive error so coverage gaps are
/// visible rather than silently evaluating to undefined.
pub(crate) fn validate_access(module: ModuleKind, path: &[FieldName]) -> Result<()> {
    match module {
        ModuleKind::Pe => pe::validate_access(path),
        ModuleKind::Elf => elf::validate_access(path),
        ModuleKind::DotNet => dotnet::validate_access(path),
        // These modules expose no data fields (only functions + constants).
        other => {
            if let Some(FieldName::Field(name)) = path.first() {
                Err(Error::new(format!(
                    "unsupported {} field: {name}",
                    other.label()
                )))
            } else {
                Err(Error::new(format!(
                    "unsupported {} field access",
                    other.label()
                )))
            }
        }
    }
}

/// A schema node in whichever module's tree is being navigated. The compiler
/// tracks one of these while lowering a field-access chain (and while typing a
/// loop/`with` variable bound to a module sub-value), so each module can define
/// its own shape without the compiler knowing about any of them.
#[derive(Clone, Copy)]
pub(crate) enum SchemaNode {
    Pe(pe::Node),
    Elf(elf::Node),
    DotNet(dotnet::Node),
}

impl SchemaNode {
    /// The root node for a module's tree, or `None` for the modules that expose
    /// only functions and constants (no navigable data).
    pub(crate) fn root(kind: ModuleKind) -> Option<Self> {
        match kind {
            ModuleKind::Pe => Some(SchemaNode::Pe(pe::Node::root())),
            ModuleKind::Elf => Some(SchemaNode::Elf(elf::Node::root())),
            ModuleKind::DotNet => Some(SchemaNode::DotNet(dotnet::Node::root())),
            _ => None,
        }
    }

    pub(crate) fn is_scalar(self) -> bool {
        match self {
            SchemaNode::Pe(n) => n.is_scalar(),
            SchemaNode::Elf(n) => n.is_scalar(),
            SchemaNode::DotNet(n) => n.is_scalar(),
        }
    }

    /// Whether the scalar that the field (or array) `name` gives, in a chain
    /// that ends on this node, is a string.
    pub(crate) fn is_string(self, name: &str) -> bool {
        match self {
            SchemaNode::Pe(_) => matches!(name, "name" | "full_name"),
            SchemaNode::Elf(_) => name == "name",
            SchemaNode::DotNet(_) => dotnet::is_string(name),
        }
    }

    pub(crate) fn field(self, name: &str) -> Result<Self> {
        Ok(match self {
            SchemaNode::Pe(n) => SchemaNode::Pe(n.field(name)?),
            SchemaNode::Elf(n) => SchemaNode::Elf(n.field(name)?),
            SchemaNode::DotNet(n) => SchemaNode::DotNet(n.field(name)?),
        })
    }

    pub(crate) fn index(self) -> Result<Self> {
        Ok(match self {
            SchemaNode::Pe(n) => SchemaNode::Pe(n.index()?),
            SchemaNode::Elf(n) => SchemaNode::Elf(n.index()?),
            SchemaNode::DotNet(n) => SchemaNode::DotNet(n.index()?),
        })
    }

    /// `(element node, number of loop variables)` when this node is iterable.
    pub(crate) fn iterable(self) -> Option<(Self, usize)> {
        match self {
            SchemaNode::Pe(n) => n.iterable().map(|(e, k)| (SchemaNode::Pe(e), k)),
            SchemaNode::Elf(n) => n.iterable().map(|(e, k)| (SchemaNode::Elf(e), k)),
            SchemaNode::DotNet(n) => n.iterable().map(|(e, k)| (SchemaNode::DotNet(e), k)),
        }
    }
}

/// A field-access step described by name only (indices are opaque here); used
/// for compile-time schema validation.
pub(crate) enum FieldName {
    Field(String),
    Index,
}

// ---------------------------------------------------------------------------
// Function resolution + dispatch
// ---------------------------------------------------------------------------

/// A resolved module function, identified concretely (overload already chosen).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum FuncId {
    // math
    MathMin,
    MathMax,
    MathAbs,
    MathToNumber,
    MathInRange,
    MathToStringDec,
    MathToStringBase,
    MathEntropyData,
    MathEntropyStr,
    MathMeanData,
    MathMeanStr,
    MathDeviationData,
    MathDeviationStr,
    MathSerialCorrelationData,
    MathSerialCorrelationStr,
    MathMonteCarloPiData,
    MathMonteCarloPiStr,
    MathCountRange,
    MathCountGlobal,
    MathPercentageRange,
    MathPercentageGlobal,
    MathModeGlobal,
    MathModeRange,
    // hash
    HashMd5Data,
    HashMd5Str,
    HashSha1Data,
    HashSha1Str,
    HashSha256Data,
    HashSha256Str,
    HashCrc32Data,
    HashCrc32Str,
    HashChecksum32Data,
    HashChecksum32Str,
    // string
    StringToInt,
    StringToIntBase,
    StringLength,
    // time
    TimeNow,
    // pe
    PeImphash,
    PeImportsDll,
    PeImportsFunc,
    PeImportsOrdinal,
    PeExportsFunc,
    PeExportsOrdinal,
    PeSectionIndexName,
    // elf
    ElfImportMd5,
    ElfTelfhash,
}

/// Resolves a module function call to a concrete [`FuncId`], choosing the
/// correct overload from the argument count and (where needed) static types.
/// Unknown functions or unsupported overloads are compile errors.
pub(crate) fn resolve_func(module: ModuleKind, name: &str, args: &[Cond]) -> Result<FuncId> {
    let kinds: Vec<ArgKind> = args.iter().map(arg_kind).collect();
    let n = args.len();
    let unsupported = || {
        Error::new(format!(
            "unsupported {}.{name}() overload ({n} args)",
            module.label()
        ))
    };
    let unknown = || Error::new(format!("unknown function {}.{name}()", module.label()));

    let id = match module {
        ModuleKind::Math => match (name, n) {
            ("min", 2) => FuncId::MathMin,
            ("max", 2) => FuncId::MathMax,
            ("abs", 1) => FuncId::MathAbs,
            ("to_number", 1) => FuncId::MathToNumber,
            ("in_range", 3) => FuncId::MathInRange,
            ("to_string", 1) => FuncId::MathToStringDec,
            ("to_string", 2) => FuncId::MathToStringBase,
            ("entropy", 2) => FuncId::MathEntropyData,
            ("entropy", 1) => FuncId::MathEntropyStr,
            ("mean", 2) => FuncId::MathMeanData,
            ("mean", 1) => FuncId::MathMeanStr,
            ("deviation", 3) => FuncId::MathDeviationData,
            ("deviation", 2) => FuncId::MathDeviationStr,
            ("serial_correlation", 2) => FuncId::MathSerialCorrelationData,
            ("serial_correlation", 1) => FuncId::MathSerialCorrelationStr,
            ("monte_carlo_pi", 2) => FuncId::MathMonteCarloPiData,
            ("monte_carlo_pi", 1) => FuncId::MathMonteCarloPiStr,
            ("count", 3) => FuncId::MathCountRange,
            ("count", 1) => FuncId::MathCountGlobal,
            ("percentage", 3) => FuncId::MathPercentageRange,
            ("percentage", 1) => FuncId::MathPercentageGlobal,
            ("mode", 0) => FuncId::MathModeGlobal,
            ("mode", 2) => FuncId::MathModeRange,
            (
                "min" | "max" | "abs" | "to_number" | "in_range" | "to_string" | "entropy" | "mean"
                | "deviation" | "serial_correlation" | "monte_carlo_pi" | "count" | "percentage"
                | "mode",
                _,
            ) => return Err(unsupported()),
            _ => return Err(unknown()),
        },
        ModuleKind::Hash => match (name, n) {
            ("md5", 2) => FuncId::HashMd5Data,
            ("md5", 1) => FuncId::HashMd5Str,
            ("sha1", 2) => FuncId::HashSha1Data,
            ("sha1", 1) => FuncId::HashSha1Str,
            ("sha256", 2) => FuncId::HashSha256Data,
            ("sha256", 1) => FuncId::HashSha256Str,
            ("crc32", 2) => FuncId::HashCrc32Data,
            ("crc32", 1) => FuncId::HashCrc32Str,
            ("checksum32", 2) => FuncId::HashChecksum32Data,
            ("checksum32", 1) => FuncId::HashChecksum32Str,
            ("md5" | "sha1" | "sha256" | "crc32" | "checksum32", _) => return Err(unsupported()),
            _ => return Err(unknown()),
        },
        ModuleKind::StringMod => match (name, n) {
            ("to_int", 1) => FuncId::StringToInt,
            ("to_int", 2) => FuncId::StringToIntBase,
            ("length", 1) => FuncId::StringLength,
            ("to_int" | "length", _) => return Err(unsupported()),
            _ => return Err(unknown()),
        },
        ModuleKind::Time => match (name, n) {
            ("now", 0) => FuncId::TimeNow,
            ("now", _) => return Err(unsupported()),
            _ => return Err(unknown()),
        },
        ModuleKind::Pe => match name {
            "imphash" if n == 0 => FuncId::PeImphash,
            "imports" => match kinds.as_slice() {
                [ArgKind::Str] => FuncId::PeImportsDll,
                [ArgKind::Str, ArgKind::Str] => FuncId::PeImportsFunc,
                [ArgKind::Str, ArgKind::Int] => FuncId::PeImportsOrdinal,
                _ => {
                    return Err(Error::new(
                        "unsupported pe.imports() overload (only string dll, \
                         (dll, func) and (dll, ordinal) forms are implemented; \
                         regexp and import_flags forms are not)",
                    ));
                }
            },
            "exports" => match kinds.as_slice() {
                [ArgKind::Str] => FuncId::PeExportsFunc,
                [ArgKind::Int] => FuncId::PeExportsOrdinal,
                _ => {
                    return Err(Error::new(
                        "unsupported pe.exports() overload (only string name and \
                         integer ordinal forms are implemented; the regexp form \
                         is not)",
                    ));
                }
            },
            "section_index" if kinds.as_slice() == [ArgKind::Str] => FuncId::PeSectionIndexName,
            _ => return Err(Error::new(format!("unsupported pe function: {name}()"))),
        },
        ModuleKind::Elf => match (name, n) {
            ("import_md5", 0) => FuncId::ElfImportMd5,
            ("telfhash", 0) => FuncId::ElfTelfhash,
            ("import_md5" | "telfhash", _) => return Err(unsupported()),
            _ => return Err(unknown()),
        },
        ModuleKind::DotNet => return Err(unknown()),
    };
    Ok(id)
}

/// `f` over the object, and the step budget charged for the bytes it read.
fn charged(
    ctx: &EvalCtx,
    f: impl FnOnce(&dyn crate::byte_source::ByteSource) -> Option<Value>,
) -> Option<Value> {
    let data = ranges::Counted::new(ctx.data);
    let value = f(&data);
    ctx.charge_read(data.read());
    value
}

/// Dispatches a resolved module function at scan time. Returns undefined
/// (`None`) exactly where yara-x would.
pub(crate) fn call(func: FuncId, ctx: &EvalCtx, args: &[Value]) -> Option<Value> {
    use FuncId::*;
    match func {
        MathMin
        | MathMax
        | MathAbs
        | MathToNumber
        | MathInRange
        | MathToStringDec
        | MathToStringBase
        | MathEntropyData
        | MathEntropyStr
        | MathMeanData
        | MathMeanStr
        | MathDeviationData
        | MathDeviationStr
        | MathSerialCorrelationData
        | MathSerialCorrelationStr
        | MathMonteCarloPiData
        | MathMonteCarloPiStr
        | MathCountRange
        | MathCountGlobal
        | MathPercentageRange
        | MathPercentageGlobal
        | MathModeGlobal
        | MathModeRange => charged(ctx, |data| {
            math::call(func, data, args, ctx.modules.ranges())
        }),

        HashMd5Data | HashMd5Str | HashSha1Data | HashSha1Str | HashSha256Data | HashSha256Str
        | HashCrc32Data | HashCrc32Str | HashChecksum32Data | HashChecksum32Str => {
            charged(ctx, |data| {
                hash::call(func, data, args, ctx.modules.ranges())
            })
        }

        StringToInt | StringToIntBase | StringLength => stringmod::call(func, args),

        TimeNow => timemod::call(func),

        PeImphash | PeImportsDll | PeImportsFunc | PeImportsOrdinal | PeExportsFunc
        | PeExportsOrdinal | PeSectionIndexName => pe::call(func, ctx.modules.pe_extra(), args),

        ElfImportMd5 => Some(Value::Str(
            ctx.modules.elf_hashes().import_md5.clone().into_bytes(),
        )),
        ElfTelfhash => ctx
            .modules
            .elf_hashes()
            .telfhash
            .clone()
            .map(|h| Value::Str(h.into_bytes())),
    }
}

/// Scans `data` with `rules` (source text) and gives the reason the scan is
/// marked incomplete, if it is.
#[cfg(test)]
pub(crate) fn scan_cut(data: &[u8], rules: &str) -> Option<String> {
    let mut db = crate::yara::YaraDb::new();
    db.extend_from_text(rules, false);
    crate::engine::reset_scan_truncated();
    let found = db.scan_source(
        &data,
        None,
        false,
        &crate::engine::WholeLimits::NONE,
        None,
        None,
    );
    assert!(found.is_empty());
    let cut = crate::engine::scan_search_cut();
    assert_eq!(crate::engine::scan_was_truncated(), cut.is_some());
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byte_source::BlockCache;

    const PE: &[u8] = include_bytes!("../testdata/tiny_pe32.exe");
    const ELF: &[u8] = include_bytes!("../../../tests/testdata/tiny_elf64");

    fn cached(data: &[u8]) -> BlockCache<std::io::Cursor<Vec<u8>>> {
        BlockCache::with_sizes(std::io::Cursor::new(data.to_vec()), 509, 8 * 509).unwrap()
    }

    /// Whether the `is_pe` of the `pe` module is true, and how many sections
    /// it counts (`None` when the module did not parse a PE).
    fn pe_sections(ctx: &ModuleCtx) -> Option<i64> {
        let Some(Value::Struct(f)) = ctx.root(ModuleKind::Pe) else {
            return None;
        };
        match (f.get("is_pe"), f.get("number_of_sections")) {
            (Some(Value::Bool(true)), Some(Value::Int(n))) => Some(*n),
            _ => None,
        }
    }

    /// The `elf` module's number of sections, `None` for an empty value.
    fn elf_sections(ctx: &ModuleCtx) -> Option<i64> {
        let Some(Value::Struct(f)) = ctx.root(ModuleKind::Elf) else {
            return None;
        };
        match f.get("number_of_sections") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        }
    }

    /// An object too large to hold gives each module the image of its format,
    /// and is a complete build when that fits; else the value for an object
    /// that is not of the format, and a build that says it is not complete.
    #[test]
    fn a_module_parses_the_image_of_an_object_too_large_to_hold() {
        let all = [ModuleKind::Pe, ModuleKind::Elf, ModuleKind::DotNet];
        let overlay = vec![b'z'; 100_000];
        let pe = [PE, &overlay].concat();
        let elf = [ELF, &overlay].concat();
        // A PE's image reaches a page past its last section's data.
        let pe_image = crate::pe::extent(&cached(&pe), 1 << 20).unwrap().image;
        assert!(pe_image > PE.len() && pe_image < pe.len());
        for (file, held, image, wants) in [
            (&pe, PE, pe_image, ModuleKind::Pe),
            (&elf, ELF, ELF.len(), ModuleKind::Elf),
        ] {
            let (whole, cut) = ModuleCtx::build(&held, &all, true, 1 << 20, false, None);
            assert_eq!(cut, None);
            let (ctx, cut) = ModuleCtx::build(&cached(file), &all, true, image, false, None);
            assert_eq!(cut, None, "{wants:?}");
            assert_eq!(pe_sections(&ctx), pe_sections(&whole), "{wants:?}");
            assert_eq!(elf_sections(&ctx), elf_sections(&whole), "{wants:?}");
            assert_eq!(ctx.entry_point, whole.entry_point, "{wants:?}");
            // One byte under the image's length.
            let (ctx, cut) = ModuleCtx::build(&cached(file), &all, true, image - 1, false, None);
            let module = wants.label();
            assert_eq!(
                cut.and_then(|c| c.reason()).as_deref(),
                Some(
                    format!("YARA module {module}: the object is past --max-object-bytes").as_str()
                )
            );
            assert_eq!(
                (pe_sections(&ctx), elf_sections(&ctx)),
                (None, None),
                "{wants:?}"
            );
        }
        assert_eq!(
            pe_sections(&ModuleCtx::build(&cached(&pe), &all, true, pe_image, false, None).0),
            Some(1)
        );
        assert_eq!(
            elf_sections(&ModuleCtx::build(&cached(&elf), &all, true, ELF.len(), false, None).0),
            Some(3)
        );
        // Another format's object is complete either way, and has no value
        // for a module that is not of its format.
        let (ctx, cut) = ModuleCtx::build(&cached(&overlay), &all, true, 10, false, None);
        assert_eq!(cut, None);
        assert_eq!((pe_sections(&ctx), elf_sections(&ctx)), (None, None));
    }

    /// A source that keeps the longest read made of it.
    struct Longest<'a>(&'a [u8], std::cell::Cell<usize>);

    impl ByteSource for Longest<'_> {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn window(&self, off: usize, len: usize) -> Cow<'_, [u8]> {
            self.1.set(self.1.get().max(len));
            let end = off.saturating_add(len).min(self.0.len());
            Cow::Borrowed(&self.0[off.min(end)..end])
        }
        fn identity(&self) -> (usize, usize) {
            (self as *const Self as usize, self.0.len())
        }
    }

    /// An object not held in memory is read whole only when it starts as a
    /// format a module imported reads.
    #[test]
    fn an_object_of_another_format_is_not_read_for_the_modules() {
        let all = [ModuleKind::Pe, ModuleKind::Elf, ModuleKind::DotNet];
        let text = vec![b'z'; 100_000];
        let src = Longest(&text, Default::default());
        let (ctx, cut) = ModuleCtx::build(&src, &all, true, 1 << 20, false, None);
        assert_eq!(cut, None);
        assert_eq!((pe_sections(&ctx), elf_sections(&ctx)), (None, None));
        assert!(src.1.get() <= 4, "{} bytes read", src.1.get());
        let src = Longest(PE, Default::default());
        let (ctx, _) = ModuleCtx::build(&src, &all, true, 1 << 20, false, None);
        assert_eq!(pe_sections(&ctx), Some(1));
        assert_eq!(src.1.get(), PE.len());
    }

    const COPIES_REASON: &str = "YARA module elf: the values copied out of the object (names, \
                                 table entries) come to more than --max-object-bytes";

    /// An object held in memory has no values cut by its size, but the names
    /// copied out of it are charged to the same limit; the reason says so.
    #[test]
    fn the_names_copied_past_the_limit_are_named_in_the_reason() {
        let reason = |cut: Option<Incomplete>| cut.and_then(|c| c.reason());
        let (_, cut) = ModuleCtx::build(&ELF, &[ModuleKind::Elf], false, usize::MAX, false, None);
        assert_eq!(cut, None);
        let (_, cut) = ModuleCtx::build(&ELF, &[ModuleKind::Elf], false, 1, false, None);
        assert_eq!(reason(cut).as_deref(), Some(COPIES_REASON));
    }

    /// An ELF with a dynamic section and no section headers copies no name,
    /// only entries: those are charged too, and the reason is the same.
    #[test]
    fn the_dynamic_entries_copied_past_the_limit_are_named_in_the_reason() {
        let mut elf = vec![0u8; 64 + 56 + 4 * 16];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4..7].copy_from_slice(&[2, 1, 1]);
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
        elf[64..68].copy_from_slice(&2u32.to_le_bytes());
        elf[72..80].copy_from_slice(&120u64.to_le_bytes());
        elf[96..104].copy_from_slice(&64u64.to_le_bytes());
        (0..4).for_each(|i| elf[120 + i * 16] = 1);
        let reason = |limit| {
            let (_, cut) = ModuleCtx::build(
                &elf.as_slice(),
                &[ModuleKind::Elf],
                false,
                limit,
                false,
                None,
            );
            cut.and_then(|c| c.reason())
        };
        assert_eq!(reason(usize::MAX), None);
        assert_eq!(reason(16 * 4), None);
        assert_eq!(reason(16 * 3).as_deref(), Some(COPIES_REASON));
    }

    /// The first section's `full_name` in the `pe` value.
    fn full_name(ctx: &ModuleCtx) -> Option<Vec<u8>> {
        let Some(Value::Struct(f)) = ctx.root(ModuleKind::Pe) else {
            return None;
        };
        let Some(Value::Array(sections)) = f.get("sections") else {
            return None;
        };
        let Some(Value::Struct(section)) = sections.first() else {
            return None;
        };
        match section.get("full_name") {
            Some(Value::Str(name)) => Some(name.clone()),
            _ => None,
        }
    }

    /// A section named by the string table, which an object too large to hold
    /// has past the end of its image: the name is not in the bytes the module
    /// was given, and the build says it is not complete.
    #[test]
    fn a_section_name_in_a_string_table_past_the_image_is_not_complete() {
        let mut pe = PE.to_vec();
        pe[0x178..0x180].copy_from_slice(b"/4\0\0\0\0\0\0");
        let at = PE.len() + 50_000;
        pe[0x8c..0x90].copy_from_slice(&(at as u32).to_le_bytes());
        pe.resize(at, 0);
        pe.extend([&9u32.to_le_bytes()[..], b"name\0"].concat());
        let image = crate::pe::extent(&cached(&pe), 1 << 20).unwrap().image;
        assert!(image < at);
        let (ctx, cut) = ModuleCtx::build(
            &pe.as_slice(),
            &[ModuleKind::Pe],
            false,
            1 << 20,
            false,
            None,
        );
        assert_eq!(cut, None);
        assert_eq!(full_name(&ctx).as_deref(), Some(&b"name"[..]));
        let (ctx, cut) =
            ModuleCtx::build(&cached(&pe), &[ModuleKind::Pe], false, image, false, None);
        assert_eq!(
            cut.and_then(|c| c.reason()).as_deref(),
            Some("YARA module pe: the object is past --max-object-bytes")
        );
        assert_eq!(full_name(&ctx).as_deref(), Some(&b"/4"[..]));
    }

    /// A table that would take more than the limit to parse is named, with its
    /// module, in the reason.
    #[test]
    fn a_table_too_large_to_parse_is_named_in_the_reason() {
        let (_, cut) = ModuleCtx::build(&PE, &[ModuleKind::Pe], false, usize::MAX, false, None);
        assert_eq!(cut, None);
        let (_, cut) = ModuleCtx::build(&PE, &[ModuleKind::Pe], false, 0, false, None);
        assert_eq!(
            cut.and_then(|c| c.reason()).as_deref(),
            Some(
                "YARA module pe: the import table would take more than --max-object-bytes to parse"
            )
        );
    }
}
