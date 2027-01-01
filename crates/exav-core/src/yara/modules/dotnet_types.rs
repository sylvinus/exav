//! `dotnet.classes`, `dotnet.typelib` and their signature decoding.
//!
//! Derived from yara-x 1.25's `lib/src/modules/dotnet/parser.rs`
//! (BSD-3-Clause), see LICENSE-YARA-X. It keeps yara-x's bounds, and what one
//! of them leaves out marks the scan incomplete.

use std::collections::HashMap;
use std::rc::Rc;

use super::*;

const MAX_PARAMS: u32 = 1000;
const MAX_ARRAY_DIMENSION: u32 = 50;
const MAX_RECURSION: usize = 16;
const MAX_TYPE_NAME_LEN: usize = 16 * 1024;
const MAX_METHOD_SIG_BYTES: usize = 32 * 1024 * 1024;
const PARAM_OVERHEAD_BYTES: usize = 64;

const PARAMS_BOUND: &str = "a method of 1,000 parameters or more";
const NESTING_BOUND: &str = "types nested more than 16 deep";
const NAME_BOUND: &str = "a type name past 16 KiB";
const SIG_BOUND: &str = "method signatures past 32 MiB";

/// Why a name or a signature gives nothing.
enum Fail {
    Malformed,
    /// One of the bounds above.
    Bound(&'static str),
}

/// A `String` of at most [`MAX_TYPE_NAME_LEN`] bytes.
#[derive(Default)]
struct Name(String);

impl Name {
    fn push(&mut self, s: &str) -> std::result::Result<(), Fail> {
        if self.0.len().saturating_add(s.len()) > MAX_TYPE_NAME_LEN {
            return Err(Fail::Bound(NAME_BOUND));
        }
        self.0.push_str(s);
        Ok(())
    }
}

/// The generic parameter names in scope of a signature.
struct Generics<'g> {
    class: &'g [String],
    method: &'g [String],
}

/// A table tag and a zero-based row, as yara-x reads a coded index.
fn coded(value: u32, tag_bits: u32) -> (u32, u32) {
    (
        value & ((1 << tag_bits) - 1),
        (value >> tag_bits).saturating_sub(1),
    )
}

/// A signed compressed integer (ECMA-335 II.23.2).
fn compressed_int(s: &[u8]) -> Option<(i32, usize)> {
    let (v, len) = compressed_uint(s)?;
    let bias = match len {
        1 => 0x40,
        2 => 0x2000,
        _ => 0x1000_0000,
    };
    let half = (v >> 1) as i32;
    Some((if v & 1 != 0 { half - bias } else { half }, len))
}

/// The next compressed integer of `sig`.
fn next_uint(sig: &mut &[u8]) -> std::result::Result<u32, Fail> {
    let (v, n) = compressed_uint(sig).ok_or(Fail::Malformed)?;
    *sig = sig.get(n..).ok_or(Fail::Malformed)?;
    Ok(v)
}

struct Types<'m, 'a> {
    m: &'m Meta<'a>,
    /// The first enclosing class of each nested class.
    enclosing: HashMap<u32, u32>,
    /// Interfaces of each class, as `TypeDefOrRef` coded indexes.
    interfaces: HashMap<u32, Vec<u32>>,
    /// Generic parameter names by `TypeOrMethodDef` tag and row.
    generics: HashMap<(u32, u32), Vec<String>>,
    sig_bytes_left: usize,
}

impl<'m, 'a> Types<'m, 'a> {
    fn new(m: &'m Meta<'a>) -> Self {
        let type_w = m.idx_w(T_TYPEDEF);
        let mut enclosing = HashMap::new();
        for r in rows(m, T_NESTEDCLASS) {
            let nested = m.idx(r, 0, type_w).saturating_sub(1);
            let outer = m.idx(r, type_w, type_w).saturating_sub(1);
            if nested != outer {
                enclosing.entry(nested).or_insert(outer);
            }
        }
        let mut interfaces: HashMap<u32, Vec<u32>> = HashMap::new();
        for r in rows(m, T_INTERFACEIMPL) {
            let class = m.idx(r, 0, type_w).saturating_sub(1);
            let interface = m.idx(r, type_w, m.type_def_or_ref());
            interfaces.entry(class).or_default().push(interface);
        }
        let mut generics: HashMap<(u32, u32), Vec<String>> = HashMap::new();
        let owner_w = m.type_or_method_def();
        for r in rows(m, T_GENERICPARAM) {
            let owner = coded(m.idx(r, 4, owner_w), 1);
            if let Some(name) = text(m, m.idx(r, 4 + owner_w, m.str_w())) {
                generics.entry(owner).or_default().push(name);
            }
        }
        Types {
            m,
            enclosing,
            interfaces,
            generics,
            sig_bytes_left: MAX_METHOD_SIG_BYTES,
        }
    }

    fn cut(&self, fail: Fail) {
        if let Fail::Bound(what) = fail {
            self.m.copies.parity_cut(ModuleKind::DotNet, what);
        }
    }

    /// The name of a `TypeDef` or `TypeRef` without its generic arity, and its
    /// namespace.
    fn type_name(&self, row: &[u8], at: usize) -> (Option<String>, Option<String>) {
        let s = self.m.str_w();
        let name = text(self.m, self.m.idx(row, at, s)).map(|mut n| {
            if let Some(tick) = n.rfind('`') {
                n.truncate(tick);
            }
            n
        });
        (name, text(self.m, self.m.idx(row, at + s, s)))
    }

    /// `namespace.name` of a `TypeDef` row, with its enclosing types when it
    /// is nested.
    fn def_name(&self, idx: u32, out: &mut Name) -> std::result::Result<(), Fail> {
        let mut parts: Vec<String> = Vec::new();
        let mut next = Some(idx);
        while let Some(idx) = next.take() {
            let row = row_at(self.m, T_TYPEDEF, idx).ok_or(Fail::Malformed)?;
            if parts.len() >= MAX_RECURSION {
                return Err(Fail::Bound(NESTING_BOUND));
            }
            // An empty name or namespace of a `TypeDef` is none.
            let (name, namespace) = self.type_name(row, 4);
            let raw = text(self.m, self.m.idx(row, 4, self.m.str_w()));
            if raw.is_none_or(|n| n.is_empty()) {
                return Err(Fail::Malformed);
            }
            parts.push(name.ok_or(Fail::Malformed)?);
            if let Some(namespace) = namespace.filter(|n| !n.is_empty()) {
                parts.push(namespace);
            }
            if matches!(le_u32(row, 0) & 0x7, 2..=7) {
                next = self.enclosing.get(&idx).copied();
            }
        }
        // As yara-x, at most `MAX_RECURSION` parts, the innermost ones.
        parts.truncate(MAX_RECURSION);
        for (i, part) in parts.iter().rev().enumerate() {
            if i > 0 {
                out.push(".")?;
            }
            out.push(part)?;
        }
        Ok(())
    }

    /// The name a `TypeDefOrRef` coded index refers to.
    fn def_or_ref(
        &self,
        index: u32,
        out: &mut Name,
        depth: &mut usize,
        generics: &Generics,
    ) -> std::result::Result<(), Fail> {
        let (tag, row) = coded(index, 2);
        match tag {
            0 => self.def_name(row, out),
            1 => {
                let r = row_at(self.m, T_TYPEREF, row).ok_or(Fail::Malformed)?;
                let (name, namespace) = self.type_name(r, self.m.resolution_scope());
                let name = name.ok_or(Fail::Malformed)?;
                if let Some(namespace) = namespace {
                    out.push(&namespace)?;
                    out.push(".")?;
                }
                out.push(&name)
            }
            2 => {
                let r = row_at(self.m, T_TYPESPEC, row).ok_or(Fail::Malformed)?;
                let mut sig = self
                    .m
                    .raw_blob(self.m.idx(r, 0, self.m.blob_w()))
                    .ok_or(Fail::Malformed)?;
                self.type_spec(&mut sig, out, depth, generics)
            }
            _ => Err(Fail::Malformed),
        }
    }

    fn full_name(&self, index: u32, depth: &mut usize, generics: &Generics) -> Option<String> {
        let mut out = Name::default();
        match self.def_or_ref(index, &mut out, depth, generics) {
            Ok(()) => Some(out.0),
            Err(fail) => {
                self.cut(fail);
                None
            }
        }
    }

    /// Writes the type that `sig` starts with (ECMA-335 II.23.2.12) and moves
    /// `sig` past it.
    fn type_spec(
        &self,
        sig: &mut &[u8],
        out: &mut Name,
        depth: &mut usize,
        generics: &Generics,
    ) -> std::result::Result<(), Fail> {
        if *depth == MAX_RECURSION {
            return Err(Fail::Bound(NESTING_BOUND));
        }
        if out.0.len() >= MAX_TYPE_NAME_LEN {
            return Err(Fail::Bound(NAME_BOUND));
        }
        let (&kind, rest) = sig.split_first().ok_or(Fail::Malformed)?;
        *sig = rest;
        *depth += 1;
        match kind {
            0x01 => out.push("void")?,
            0x02 => out.push("bool")?,
            0x03 => out.push("char")?,
            0x04 => out.push("sbyte")?,
            0x05 => out.push("byte")?,
            0x06 => out.push("short")?,
            0x07 => out.push("ushort")?,
            0x08 => out.push("int")?,
            0x09 => out.push("uint")?,
            0x0A => out.push("long")?,
            0x0B => out.push("ulong")?,
            0x0C => out.push("float")?,
            0x0D => out.push("double")?,
            0x0E => out.push("string")?,
            0x16 => out.push("TypedReference")?,
            0x18 => out.push("IntPtr")?,
            0x19 => out.push("UintPtr")?,
            0x1C => out.push("object")?,
            // Ptr
            0x0F => {
                out.push("Ptr<")?;
                self.type_spec(sig, out, depth, generics)?;
                out.push(">")?;
            }
            // ByRef
            0x10 => {
                out.push("ref ")?;
                self.type_spec(sig, out, depth, generics)?;
            }
            // ValueType, Class
            0x11 | 0x12 => {
                let index = next_uint(sig)?;
                self.def_or_ref(index, out, depth, generics)?;
            }
            // Var, MVar
            0x13 | 0x1E => {
                let index = next_uint(sig)? as usize;
                let names = if kind == 0x13 {
                    generics.class
                } else {
                    generics.method
                };
                out.push(names.get(index).ok_or(Fail::Malformed)?)?;
            }
            // Array
            0x14 => {
                self.type_spec(sig, out, depth, generics)?;
                let dimensions = next_uint(sig)?;
                let count = |sig: &mut &[u8]| match next_uint(sig)? {
                    n if n <= MAX_ARRAY_DIMENSION => Ok(n),
                    _ => Err(Fail::Malformed),
                };
                if dimensions > MAX_ARRAY_DIMENSION {
                    return Err(Fail::Malformed);
                }
                let sizes = (0..count(sig)?)
                    .map(|_| next_uint(sig).map(|s| s as i32))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let lower = (0..count(sig)?)
                    .map(|_| {
                        let (v, n) = compressed_int(sig).ok_or(Fail::Malformed)?;
                        *sig = sig.get(n..).ok_or(Fail::Malformed)?;
                        Ok(v)
                    })
                    .collect::<std::result::Result<Vec<_>, Fail>>()?;
                out.push("[")?;
                for i in 0..dimensions as usize {
                    match (lower.get(i).copied(), sizes.get(i).copied()) {
                        (Some(0), Some(size)) => out.push(&size.to_string())?,
                        (Some(l), Some(size)) if size >= 1 => {
                            let top = i64::from(l) + i64::from(size) - 1;
                            out.push(&format!("{l}...{top}"))?;
                        }
                        (Some(l), None) => out.push(&format!("{l}..."))?,
                        (None, Some(size)) => out.push(&size.to_string())?,
                        _ => {}
                    }
                    if i + 1 != dimensions as usize {
                        out.push(",")?;
                    }
                }
                out.push("]")?;
            }
            // SzArray
            0x1D => {
                self.type_spec(sig, out, depth, generics)?;
                out.push("[]")?;
            }
            // GenericInst
            0x15 => {
                self.type_spec(sig, out, depth, generics)?;
                let count = next_uint(sig)?;
                if count >= MAX_PARAMS {
                    return Err(Fail::Bound(PARAMS_BOUND));
                }
                out.push("<")?;
                for i in 1..=count {
                    self.type_spec(sig, out, depth, generics)?;
                    if i < count {
                        out.push(",")?;
                    }
                }
                out.push(">")?;
            }
            // FnPtr
            0x1B => {
                *sig = sig.get(1..).ok_or(Fail::Malformed)?;
                let count = next_uint(sig)?;
                if count >= MAX_PARAMS {
                    return Err(Fail::Bound(PARAMS_BOUND));
                }
                out.push("FnPtr<")?;
                self.type_spec(sig, out, depth, generics)?;
                out.push("(")?;
                for i in 1..=count {
                    self.type_spec(sig, out, depth, generics)?;
                    if i < count {
                        out.push(", ")?;
                    }
                }
                out.push(")>")?;
            }
            // CModReqd, CModOpt
            0x1F | 0x20 => {
                next_uint(sig)?;
                self.type_spec(sig, out, depth, generics)?;
            }
            _ => return Err(Fail::Malformed),
        }
        *depth -= 1;
        Ok(())
    }

    /// One method, or `None` for one yara-x leaves out.
    fn method(&mut self, idx: u32, row: &[u8], class_generics: &[String]) -> Option<Value> {
        if self.sig_bytes_left == 0 {
            self.cut(Fail::Bound(SIG_BOUND));
            return None;
        }
        let m = self.m;
        let (s, b) = (m.str_w(), m.blob_w());
        let flags = le_u16(row, 6);
        let name = text(m, m.idx(row, 8, s))?;
        let sig = m.raw_blob(m.idx(row, 8 + s, b))?;
        let param_list = m.idx(row, 8 + s + b, m.idx_w(T_PARAM)).saturating_sub(1);
        let (&sig_flags, mut sig) = sig.split_first()?;
        if sig_flags & 0x10 != 0 {
            next_uint(&mut sig).ok()?;
        }
        let param_count = next_uint(&mut sig).ok()?;
        if param_count >= MAX_PARAMS {
            self.cut(Fail::Bound(PARAMS_BOUND));
            return None;
        }
        let method_generics = self.generics.get(&(1, idx)).cloned().unwrap_or_default();
        let generics = Generics {
            class: class_generics,
            method: &method_generics,
        };

        let mut depth = 0;
        let mut return_type = Name::default();
        let parsed = self.type_spec(&mut sig, &mut return_type, &mut depth, &generics);
        let mut left = self.sig_bytes_left;
        let cost = return_type.0.len();
        if !charge(&mut left, cost) {
            self.sig_bytes_left = left;
            self.cut(Fail::Bound(SIG_BOUND));
            return None;
        }
        if let Err(fail) = parsed {
            self.sig_bytes_left = left;
            self.cut(fail);
            return None;
        }

        let mut params = Vec::new();
        for i in 0..param_count {
            if left == 0 {
                self.sig_bytes_left = left;
                self.cut(Fail::Bound(SIG_BOUND));
                return None;
            }
            let param_name = row_at(m, T_PARAM, param_list.saturating_add(i))
                .and_then(|r| text(m, m.idx(r, 4, s)))
                .unwrap_or_else(|| format!("P_{i}"));
            let mut param_type = Name::default();
            let parsed = self.type_spec(&mut sig, &mut param_type, &mut depth, &generics);
            let cost = PARAM_OVERHEAD_BYTES.saturating_add(param_type.0.len());
            if !charge(&mut left, cost) {
                self.sig_bytes_left = left;
                self.cut(Fail::Bound(SIG_BOUND));
                return None;
            }
            if let Err(fail) = parsed {
                self.sig_bytes_left = left;
                self.cut(fail);
                return None;
            }
            // The names are charged as they are read; this is the entry.
            m.copies.take(cost);
            let mut p = Fields::new();
            p.insert("name".into(), string_value(param_name));
            p.insert("type".into(), string_value(param_type.0));
            params.push(Value::Struct(Rc::new(p)));
        }
        self.sig_bytes_left = left;

        let mut f = Fields::new();
        // Constructors have no return type, as in yara-x.
        if !matches!(name.as_str(), ".ctor" | ".cctor") {
            m.copies.take(return_type.0.len());
            f.insert("return_type".into(), string_value(return_type.0));
        }
        f.insert("name".into(), string_value(name));
        let visibility = match flags & 0x7 {
            2 => "private protected",
            3 => "internal",
            4 => "protected",
            5 => "protected internal",
            6 => "public",
            _ => "private",
        };
        f.insert("visibility".into(), string_value(visibility.into()));
        for (field, bit) in [
            ("abstract", 0x400),
            ("final", 0x20),
            ("static", 0x10),
            ("virtual", 0x40),
        ] {
            f.insert(field.into(), Value::Bool(flags & bit != 0));
        }
        counted(&mut f, "number_of_parameters", "parameters", params);
        let method_generics = method_generics.into_iter().map(string_value).collect();
        counted(
            &mut f,
            "number_of_generic_parameters",
            "generic_parameters",
            method_generics,
        );
        Some(Value::Struct(Rc::new(f)))
    }

    fn classes(&mut self) -> Vec<Value> {
        let m = self.m;
        let (s, def_or_ref) = (m.str_w(), m.type_def_or_ref());
        let method_at = 4 + 2 * s + def_or_ref + m.idx_w(T_FIELD);
        let type_defs: Vec<&[u8]> = rows(m, T_TYPEDEF).collect();
        let method_defs: Vec<&[u8]> = rows(m, T_METHODDEF).collect();
        let method_list =
            |r: &[u8]| m.idx(r, method_at, m.idx_w(T_METHODDEF)).saturating_sub(1) as usize;
        // For each type, the next one whose `method_list` is not lower: what
        // ends its methods.
        let mut ends = vec![None; type_defs.len()];
        let mut open: Vec<usize> = Vec::new();
        for (i, r) in type_defs.iter().enumerate() {
            let start = method_list(r);
            while let Some(&at) = open.last() {
                if method_list(type_defs[at]) > start {
                    break;
                }
                ends[at] = Some(start);
                open.pop();
            }
            open.push(i);
        }

        let mut classes = Vec::new();
        // Some writers give a type without methods a `method_list` of 1, so a
        // list that goes back has no methods.
        let mut highest = 0;
        for (idx, row) in type_defs.iter().enumerate() {
            match text(m, m.idx(row, 4, s)) {
                Some(name) if !name.is_empty() && name != "<Module>" => {}
                _ => continue,
            }
            let flags = le_u32(row, 0);
            let class_generics = self
                .generics
                .get(&(0, idx as u32))
                .cloned()
                .unwrap_or_default();

            let start = method_list(row);
            let range = if start >= highest {
                highest = ends[idx].unwrap_or(usize::MAX);
                Some(start..ends[idx].unwrap_or(method_defs.len()))
            } else {
                None
            };
            let mut methods = Vec::new();
            if let Some(range) = range
                && let Some(list) = method_defs.get(range)
            {
                for (i, r) in list.iter().enumerate() {
                    methods.extend(self.method((start + i) as u32, r, &class_generics));
                }
            }

            let generics = Generics {
                class: &class_generics,
                method: &[],
            };
            let mut base_types = Vec::new();
            let extends = m.idx(row, 4 + 2 * s, def_or_ref);
            base_types.extend(self.full_name(extends, &mut 0, &generics));
            if let Some(interfaces) = self.interfaces.get(&(idx as u32)) {
                for &interface in interfaces {
                    base_types.extend(self.full_name(interface, &mut 0, &generics));
                }
            }
            let base_types = base_types
                .into_iter()
                .filter(|n| m.copies.take(n.len()))
                .map(string_value)
                .collect();

            let mut f = Fields::new();
            let mut full = Name::default();
            match self.def_name(idx as u32, &mut full) {
                Ok(()) if m.copies.take(full.0.len() * 2) => {
                    let full = full.0;
                    let name = match full.rsplit_once('.') {
                        Some((namespace, name)) => {
                            f.insert("namespace".into(), string_value(namespace.into()));
                            name
                        }
                        None => &full,
                    };
                    f.insert("name".into(), string_value(name.into()));
                    f.insert("fullname".into(), string_value(full));
                }
                Ok(()) => {}
                Err(fail) => self.cut(fail),
            }
            let visibility = match flags & 0x7 {
                0 | 5 => "internal",
                1 | 2 => "public",
                3 => "private",
                4 => "protected",
                6 => "private protected",
                _ => "protected internal",
            };
            f.insert("visibility".into(), string_value(visibility.into()));
            let kind = if flags & 0x20 != 0 {
                "interface"
            } else {
                "class"
            };
            f.insert("type".into(), string_value(kind.into()));
            f.insert("abstract".into(), Value::Bool(flags & 0x80 != 0));
            f.insert("sealed".into(), Value::Bool(flags & 0x100 != 0));
            counted(&mut f, "number_of_methods", "methods", methods);
            counted(&mut f, "number_of_base_types", "base_types", base_types);
            counted(
                &mut f,
                "number_of_generic_parameters",
                "generic_parameters",
                class_generics.into_iter().map(string_value).collect(),
            );
            classes.push(Value::Struct(Rc::new(f)));
        }
        classes
    }
}

/// Takes `cost` from a budget, which a cost past it empties.
fn charge(left: &mut usize, cost: usize) -> bool {
    let fits = cost <= *left;
    *left = left.saturating_sub(cost);
    fits
}

fn rows<'a>(m: &Meta<'a>, table: usize) -> impl Iterator<Item = &'a [u8]> {
    (0..m.value_rows(table)).map_while(move |i| m.row(table, i))
}

/// Row `i` of a table that another row names. One that the table holds past
/// the rows that are read marks the scan incomplete.
fn row_at<'a>(m: &Meta<'a>, table: usize, i: u32) -> Option<&'a [u8]> {
    if i >= MAX_ROWS && i < m.rows[table] && table < m.stop {
        m.copies.parity_cut(ModuleKind::DotNet, ROWS_BOUND);
    }
    m.row(table, i)
}

/// A string of `#Strings` as text.
fn text(m: &Meta, index: u32) -> Option<String> {
    m.string(index).and_then(|s| String::from_utf8(s).ok())
}

fn string_value(s: String) -> Value {
    Value::Str(s.into_bytes())
}

/// Inserts `array` and its length.
fn counted(f: &mut Fields, count: &str, name: &str, array: Vec<Value>) {
    f.insert(count.into(), Value::Int(array.len() as i64));
    f.insert(name.into(), Value::Array(Rc::new(array)));
}

/// `dotnet.classes`.
pub(super) fn classes(m: &Meta) -> Vec<Value> {
    Types::new(m).classes()
}

/// `dotnet.typelib`: the string of the assembly's `GuidAttribute`.
pub(super) fn typelib(m: &Meta) -> Option<Vec<u8>> {
    let (parent_w, type_w) = (m.has_custom_attribute(), m.custom_attribute_type());
    let row = rows(m, T_CUSTOMATTRIBUTE).find(|r| {
        // `Assembly` is tag 14 of a parent, `MemberRef` tag 3 of a type.
        let (parent, _) = coded(m.idx(r, 0, parent_w), 5);
        let (kind, member) = coded(m.idx(r, parent_w, type_w), 3);
        if parent != 14 || kind != 3 {
            return false;
        }
        let Some(member) = row_at(m, T_MEMBERREF, member) else {
            return false;
        };
        // `TypeRef` is tag 1 of a `MemberRefParent`.
        let (class_kind, class) = coded(m.idx(member, 0, m.member_ref_parent()), 3);
        class_kind == 1
            && row_at(m, T_TYPEREF, class).is_some_and(|r| {
                text(m, m.idx(r, m.resolution_scope(), m.str_w())).as_deref()
                    == Some("GuidAttribute")
            })
    })?;
    let value = m.raw_blob(m.idx(row, parent_w + type_w, m.blob_w()))?;
    // A prolog of two bytes, then a string with its length in one.
    let (&len, rest) = value.get(2..)?.split_first()?;
    let name = std::str::from_utf8(rest.get(..usize::from(len))?).ok()?;
    m.copies.take(name.len()).then(|| name.as_bytes().to_vec())
}
