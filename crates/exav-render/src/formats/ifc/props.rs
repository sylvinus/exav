//! What an IFC file says of one element, on request: its GlobalId, type,
//! material, and its property sets and quantity sets with their values and
//! units.
//!
//! Written from buildingSMART's published schemas (IFC2X3, IFC4, IFC4X3):
//! `IfcRelDefinesByProperties` gives an element its sets, `IfcRelDefinesByType`
//! its type, whose `HasPropertySets` are sets too, `IfcRelAssociatesMaterial`
//! its material. A set is an `IfcPropertySet` (single, enumerated, bounded,
//! list, table, reference and complex properties) or an `IfcElementQuantity`
//! (length, area, volume, count, weight, time). Predefined property sets are
//! left out.
//!
//! [`Props`] keeps the file and its index, so that nothing is read again for
//! each element asked about; the relations are collected once, on the first
//! question. Every text is the file's, decoded and not interpreted, and the
//! answer for one element is bounded: its names and values may come to
//! [`Limits::max_bytes`], past which the answer is cut and says so. A text
//! that is longer than what is left is not decoded.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use super::step::{Detached, StepFile, Value, decode_string};

/// What an entry of the answer weighs beyond its text: the punctuation of
/// the JSON a page is given, about.
const ENTRY_BYTES: usize = 32;

/// Most bytes of names and values an answer may hold by default.
pub const DEFAULT_MAX_BYTES: usize = 256 * 1024;

/// How much an answer may hold.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes of names and values, each entry weighing [`ENTRY_BYTES`] more;
    /// `usize::MAX` for no limit.
    pub max_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKind {
    /// An `IfcPropertySet`.
    Properties,
    /// An `IfcElementQuantity`.
    Quantities,
}

/// One property or quantity: its name, its value as text, and the symbol of
/// its unit (empty for none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub value: String,
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    pub name: String,
    pub kind: SetKind,
    /// The set belongs to the element's type, not to the element.
    pub from_type: bool,
    pub items: Vec<Item>,
}

/// The type object of an element (`IfcWallType`...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    /// As the file writes it, in upper case (`IFCWALLTYPE`).
    pub class: String,
    pub name: String,
}

/// What the file says of an element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Details {
    pub global_id: String,
    /// As the file writes it, in upper case (`IFCWALL`).
    pub class: String,
    pub name: String,
    pub type_info: Option<TypeInfo>,
    /// The names of its materials: of its own or else of its type's.
    pub materials: Vec<String>,
    /// Its sets, then those of its type.
    pub sets: Vec<Set>,
    /// There was more than [`Limits::max_bytes`] to say: this is the start.
    pub truncated: bool,
}

/// An IFC file kept, indexed, for questions about its elements.
pub struct Props {
    bytes: Vec<u8>,
    index: Option<Detached>,
    tables: Option<Tables>,
}

impl Props {
    pub(super) fn new(bytes: Vec<u8>, index: Detached) -> Self {
        Self {
            bytes,
            index: Some(index),
            tables: None,
        }
    }

    /// The bytes and the index kept, which is what a question costs in
    /// memory before its relations are collected.
    pub fn kept_bytes(&self) -> usize {
        self.bytes.len()
    }

    /// What the file says of the element `#id`, or `None` for an instance
    /// that is not there or has no attributes.
    pub fn element(&mut self, id: u32, limits: &Limits) -> Option<Details> {
        let file = self.index.take()?.attach(&self.bytes)?;
        let tables = self.tables.get_or_insert_with(|| Tables::build(&file));
        let details = Ctx::new(&file, tables, limits.max_bytes).details(id);
        self.index = Some(file.detach());
        details
    }
}

/// The relations the questions follow, collected from the whole file once.
struct Tables {
    /// The sets (or lists of sets) of each `IfcRelDefinesByProperties`.
    definitions: Vec<Vec<u32>>,
    /// Object -> the relations that give it sets, as places in `definitions`.
    defined_by: HashMap<u32, Vec<usize>>,
    /// Object -> its type.
    type_of: HashMap<u32, u32>,
    /// Object -> its material.
    material_of: HashMap<u32, u32>,
    /// The project's units, by unit type (`LENGTHUNIT`): their symbols.
    units: HashMap<Vec<u8>, String>,
}

/// How many times the bytes of the file one question may read.
const READS_OF_FILE: usize = 8;

/// The instances of a file, read within a bound: any number of properties can
/// name one record, which is read for each.
struct Reads<'a, 'f> {
    f: &'a StepFile<'f>,
    /// Bytes of records that may still be read; none once one did not fit.
    left: Cell<usize>,
    spent: Cell<bool>,
}

impl<'a, 'f> Reads<'a, 'f> {
    fn new(f: &'a StepFile<'f>) -> Self {
        Reads {
            f,
            left: Cell::new(f.bytes().saturating_mul(READS_OF_FILE)),
            spent: Cell::new(false),
        }
    }

    /// The type and the parameters of `#id`.
    fn get(&self, id: u32) -> Option<(&'a [u8], Vec<Value<'f>>)> {
        let size = self.f.raw(id)?.len();
        match self.left.get().checked_sub(size) {
            Some(left) => self.left.set(left),
            None => {
                self.left.set(0);
                self.spent.set(true);
                return None;
            }
        }
        self.f.get(id)
    }
}

/// The instances a reference or a list of references names.
fn refs(v: Option<&Value<'_>>) -> Vec<u32> {
    match v {
        Some(Value::Ref(r)) => vec![*r],
        Some(v) => v
            .list()
            .map(|l| l.iter().filter_map(Value::id).collect())
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

impl Tables {
    fn build(f: &StepFile<'_>) -> Self {
        let mut definitions = Vec::new();
        let mut defined_by: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut type_of = HashMap::new();
        let mut material_of = HashMap::new();
        for rel in f.of_type(b"IFCRELDEFINESBYPROPERTIES") {
            let Some(p) = f.params(rel) else { continue };
            let at = definitions.len();
            definitions.push(refs(p.get(5)));
            for object in refs(p.get(4)) {
                let of = defined_by.entry(object).or_default();
                if of.last() != Some(&at) {
                    of.push(at);
                }
            }
        }
        for (name, table) in [
            (&b"IFCRELDEFINESBYTYPE"[..], &mut type_of),
            (&b"IFCRELASSOCIATESMATERIAL"[..], &mut material_of),
        ] {
            for rel in f.of_type(name) {
                let Some(p) = f.params(rel) else { continue };
                let Some(target) = p.get(5).and_then(Value::id) else {
                    continue;
                };
                for object in refs(p.get(4)) {
                    table.entry(object).or_insert(target);
                }
            }
        }
        Tables {
            definitions,
            defined_by,
            type_of,
            material_of,
            units: project_units(&Reads::new(f)),
        }
    }
}

/// The units of the project (`IfcUnitAssignment`), by unit type.
fn project_units(f: &Reads<'_, '_>) -> HashMap<Vec<u8>, String> {
    let file = f.f;
    let assignment = file
        .of_type(b"IFCPROJECT")
        .next()
        .and_then(|p| file.params(p))
        .and_then(|p| p.get(8).and_then(Value::id))
        .or_else(|| file.of_type(b"IFCUNITASSIGNMENT").next());
    let mut units = HashMap::new();
    let Some(list) = assignment.and_then(|a| file.params(a)) else {
        return units;
    };
    for id in refs(list.first()) {
        let Some((ty, p)) = f.get(id) else { continue };
        let key = match ty {
            b"IFCMONETARYUNIT" => Some(b"MONETARYUNIT".to_vec()),
            _ => p.get(1).and_then(Value::enumeration).map(<[u8]>::to_vec),
        };
        if let (Some(key), Some(symbol)) = (key, unit_symbol(f, id)) {
            units.entry(key).or_insert(symbol);
        }
    }
    units
}

const SI_NAMES: &[(&[u8], &str)] = &[
    (b"METRE", "m"),
    (b"GRAM", "g"),
    (b"SECOND", "s"),
    (b"AMPERE", "A"),
    (b"KELVIN", "K"),
    (b"MOLE", "mol"),
    (b"CANDELA", "cd"),
    (b"RADIAN", "rad"),
    (b"STERADIAN", "sr"),
    (b"HERTZ", "Hz"),
    (b"NEWTON", "N"),
    (b"PASCAL", "Pa"),
    (b"JOULE", "J"),
    (b"WATT", "W"),
    (b"COULOMB", "C"),
    (b"VOLT", "V"),
    (b"FARAD", "F"),
    (b"OHM", "\u{3a9}"),
    (b"SIEMENS", "S"),
    (b"WEBER", "Wb"),
    (b"TESLA", "T"),
    (b"HENRY", "H"),
    (b"DEGREE_CELSIUS", "\u{b0}C"),
    (b"LUMEN", "lm"),
    (b"LUX", "lx"),
    (b"BECQUEREL", "Bq"),
    (b"GRAY", "Gy"),
    (b"SIEVERT", "Sv"),
];

const SI_PREFIXES: &[(&[u8], &str)] = &[
    (b"EXA", "E"),
    (b"PETA", "P"),
    (b"TERA", "T"),
    (b"GIGA", "G"),
    (b"MEGA", "M"),
    (b"KILO", "k"),
    (b"HECTO", "h"),
    (b"DECA", "da"),
    (b"DECI", "d"),
    (b"CENTI", "c"),
    (b"MILLI", "m"),
    (b"MICRO", "\u{b5}"),
    (b"NANO", "n"),
    (b"PICO", "p"),
    (b"FEMTO", "f"),
    (b"ATTO", "a"),
];

/// The symbol of a named unit: an SI unit with its prefix, or the name of a
/// unit that is converted from one or depends on its context.
fn named_symbol(f: &Reads<'_, '_>, id: u32) -> Option<String> {
    let (ty, p) = f.get(id)?;
    match ty {
        b"IFCSIUNIT" => {
            let name = p.get(3).and_then(Value::enumeration)?;
            let prefix = p
                .get(2)
                .and_then(Value::enumeration)
                .and_then(|e| SI_PREFIXES.iter().find(|(n, _)| *n == e))
                .map_or("", |(_, s)| s);
            let (base, power) = match name {
                b"SQUARE_METRE" => (&b"METRE"[..], "\u{b2}"),
                b"CUBIC_METRE" => (&b"METRE"[..], "\u{b3}"),
                other => (other, ""),
            };
            let symbol = SI_NAMES.iter().find(|(n, _)| *n == base).map_or_else(
                || String::from_utf8_lossy(base).to_lowercase(),
                |(_, s)| (*s).to_string(),
            );
            Some(format!("{prefix}{symbol}{power}"))
        }
        b"IFCCONVERSIONBASEDUNIT" | b"IFCCONTEXTDEPENDENTUNIT" => {
            p.get(2).and_then(Value::text).filter(|s| !s.is_empty())
        }
        _ => None,
    }
}

/// An exponent in superscript digits.
fn superscript(n: i64) -> String {
    n.to_string()
        .chars()
        .map(|c| match c {
            '-' => '\u{207b}',
            '0' => '\u{2070}',
            '1' => '\u{b9}',
            '2' => '\u{b2}',
            '3' => '\u{b3}',
            d => char::from_u32(0x2070 + u32::from(d) - u32::from('0')).unwrap_or(d),
        })
        .collect()
}

/// The symbol of a unit of the file: a named one, a derived one (`W·m⁻¹·K⁻¹`
/// from its elements) or a currency.
fn unit_symbol(f: &Reads<'_, '_>, id: u32) -> Option<String> {
    let (ty, p) = f.get(id)?;
    match ty {
        b"IFCDERIVEDUNIT" => {
            let parts: Vec<String> = refs(p.first())
                .into_iter()
                .filter_map(|e| {
                    let (_, el) = f.get(e)?;
                    let symbol = named_symbol(f, el.first()?.id()?)?;
                    let exponent = el.get(1).and_then(Value::int).unwrap_or(1);
                    Some(if exponent == 1 {
                        symbol
                    } else {
                        format!("{symbol}{}", superscript(exponent))
                    })
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join("\u{b7}"))
        }
        b"IFCMONETARYUNIT" => match p.first()? {
            Value::Str(_) => p.first().and_then(Value::text),
            v => v
                .enumeration()
                .map(|e| String::from_utf8_lossy(e).into_owned()),
        },
        _ => named_symbol(f, id),
    }
}

/// The unit type that a value of this measure type (`IFCLENGTHMEASURE`) is
/// in, as the project's units name them (`LENGTHUNIT`), or none for a type
/// that is not a measure (`IFCLABEL`) or one with no unit.
fn measure_unit_type(measure: &[u8]) -> Option<Vec<u8>> {
    let upper = measure.to_ascii_uppercase();
    let name = upper.strip_prefix(b"IFC")?.strip_suffix(b"MEASURE")?;
    let name = name
        .strip_prefix(b"POSITIVE")
        .or_else(|| name.strip_prefix(b"NONNEGATIVE"))
        .unwrap_or(name);
    let mut key = name.to_vec();
    key.extend_from_slice(b"UNIT");
    Some(key)
}

/// What is left of the answer's bytes.
struct Budget {
    left: usize,
    cut: bool,
}

impl Budget {
    /// Spends `n` bytes; false, with nothing left, when there are not `n`.
    fn take(&mut self, n: usize) -> bool {
        match self.left.checked_sub(n) {
            Some(l) => {
                self.left = l;
                true
            }
            None => {
                self.give_up();
                false
            }
        }
    }

    /// Nothing more is said.
    fn give_up(&mut self) {
        self.left = 0;
        self.cut = true;
    }
}

struct Ctx<'a, 'f> {
    f: Reads<'a, 'f>,
    t: &'a Tables,
    budget: Budget,
    /// The complex properties already read: each is, once.
    complex: HashSet<u32>,
}

impl<'a, 'f> Ctx<'a, 'f> {
    fn new(f: &'a StepFile<'f>, t: &'a Tables, max_bytes: usize) -> Self {
        Ctx {
            f: Reads::new(f),
            t,
            budget: Budget {
                left: max_bytes,
                cut: false,
            },
            complex: HashSet::new(),
        }
    }

    fn details(mut self, id: u32) -> Option<Details> {
        let (ty, p) = self.f.get(id)?;
        let mut d = Details {
            class: String::from_utf8_lossy(ty).into_owned(),
            ..Details::default()
        };
        d.global_id = self.text(p.first()).unwrap_or_default();
        d.name = self.text(p.get(2)).unwrap_or_default();
        let type_id = self.t.type_of.get(&id).copied();
        if let Some((tty, tp)) = type_id.and_then(|t| self.f.get(t)) {
            d.type_info = Some(TypeInfo {
                class: String::from_utf8_lossy(tty).into_owned(),
                name: self.text(tp.get(2)).unwrap_or_default(),
            });
        }
        let material = self
            .t
            .material_of
            .get(&id)
            .or_else(|| type_id.and_then(|t| self.t.material_of.get(&t)))
            .copied();
        if let Some(m) = material {
            d.materials = self.materials(m);
        }
        // The element's own sets, then its type's.
        let mut read: HashSet<u32> = HashSet::new();
        let mut owners = vec![(id, false)];
        if let Some(t) = type_id {
            owners.push((t, true));
        }
        for (owner, from_type) in owners {
            let relations = self.t.defined_by.get(&owner).into_iter().flatten();
            let mut definitions: Vec<u32> = relations
                .flat_map(|&r| self.t.definitions[r].iter().copied())
                .collect();
            if from_type && let Some((_, tp)) = self.f.get(owner) {
                // `IfcTypeObject.HasPropertySets`.
                definitions.extend(refs(tp.get(5)));
            }
            for definition in definitions {
                if self.budget.cut {
                    break;
                }
                if !read.insert(definition) {
                    continue;
                }
                if let Some(set) = self.set(definition, from_type) {
                    d.sets.push(set);
                }
            }
        }
        d.truncated = self.budget.cut || self.f.spent.get();
        Some(d)
    }

    /// A text of the file, decoded, not yet counted: `None` when what is left
    /// is less than its bytes, which are then not decoded.
    fn decode(&mut self, raw: &[u8]) -> Option<String> {
        if raw.len() > self.budget.left {
            self.budget.give_up();
            return None;
        }
        Some(decode_string(raw))
    }

    /// A string parameter, decoded and counted: `None` when it is not a
    /// string or does not fit.
    fn text(&mut self, v: Option<&Value<'_>>) -> Option<String> {
        let raw = match v? {
            Value::Str(s) => s,
            Value::Typed(_, inner) => match &**inner {
                Value::Str(s) => s,
                _ => return None,
            },
            _ => return None,
        };
        let s = self.decode(raw)?;
        self.budget.take(s.len()).then_some(s)
    }

    /// The names of the materials a material select stands for.
    fn materials(&mut self, id: u32) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let mut todo = vec![id];
        // A select is a material, a list of them, a layer set or a profile
        // set or constituent set (with or without their usage), whose
        // layers, profiles and constituents name materials. Each instance is
        // looked at once.
        let mut seen = HashSet::new();
        while let Some(id) = todo.pop() {
            if self.budget.cut || !seen.insert(id) {
                continue;
            }
            let Some((ty, p)) = self.f.get(id) else {
                continue;
            };
            match ty {
                b"IFCMATERIAL" => {
                    if let Some(name) = self.text(p.first())
                        && !names.contains(&name)
                    {
                        names.push(name);
                    }
                }
                b"IFCMATERIALLIST" | b"IFCMATERIALLAYERSET" => {
                    todo.extend(refs(p.first()).into_iter().rev());
                }
                b"IFCMATERIALLAYERSETUSAGE" | b"IFCMATERIALPROFILESETUSAGE" => {
                    todo.extend(refs(p.first()));
                }
                b"IFCMATERIALLAYER" => todo.extend(refs(p.first())),
                b"IFCMATERIALPROFILESET" | b"IFCMATERIALCONSTITUENTSET" => {
                    todo.extend(refs(p.get(2)).into_iter().rev());
                }
                b"IFCMATERIALPROFILE" | b"IFCMATERIALCONSTITUENT" => todo.extend(refs(p.get(2))),
                _ => {}
            }
        }
        names
    }

    /// One set: a property set or a quantity set; `None` for what is neither.
    fn set(&mut self, id: u32, from_type: bool) -> Option<Set> {
        let (ty, p) = self.f.get(id)?;
        let (kind, at) = match ty {
            b"IFCPROPERTYSET" => (SetKind::Properties, 4),
            b"IFCELEMENTQUANTITY" => (SetKind::Quantities, 5),
            _ => return None,
        };
        if !self.budget.take(ENTRY_BYTES) {
            return None;
        }
        let name = self.text(p.get(2)).unwrap_or_default();
        let members = refs(p.get(at));
        let mut items = Vec::new();
        match kind {
            SetKind::Properties => self.properties(members, &mut items),
            SetKind::Quantities => self.quantities(&members, &mut items),
        }
        Some(Set {
            name,
            kind,
            from_type,
            items,
        })
    }

    fn quantities(&mut self, ids: &[u32], out: &mut Vec<Item>) {
        for &id in ids {
            if self.budget.cut {
                return;
            }
            let Some((ty, p)) = self.f.get(id) else {
                continue;
            };
            let unit_type: Option<&[u8]> = match ty {
                b"IFCQUANTITYLENGTH" => Some(b"LENGTHUNIT"),
                b"IFCQUANTITYAREA" => Some(b"AREAUNIT"),
                b"IFCQUANTITYVOLUME" => Some(b"VOLUMEUNIT"),
                b"IFCQUANTITYWEIGHT" => Some(b"MASSUNIT"),
                b"IFCQUANTITYTIME" => Some(b"TIMEUNIT"),
                b"IFCQUANTITYCOUNT" | b"IFCQUANTITYNUMBER" => None,
                _ => continue,
            };
            if !self.budget.take(ENTRY_BYTES) {
                return;
            }
            let name = self.text(p.first()).unwrap_or_default();
            let value = p.get(3).map(number).unwrap_or_default();
            if !self.budget.take(value.len()) {
                return;
            }
            // The quantity's own unit, else the project's.
            let unit = p
                .get(2)
                .and_then(Value::id)
                .and_then(|u| unit_symbol(&self.f, u))
                .or_else(|| unit_type.and_then(|t| self.t.units.get(t).cloned()))
                .unwrap_or_default();
            if !self.budget.take(unit.len()) {
                return;
            }
            out.push(Item { name, value, unit });
        }
    }

    /// The properties of a set, those inside complex properties too, named
    /// `Complex.Property`. Each complex property is read once, and no
    /// recursion follows the file's nesting.
    fn properties(&mut self, top: Vec<u32>, out: &mut Vec<Item>) {
        let mut stack: Vec<(Vec<u32>, usize, String)> = vec![(top, 0, String::new())];
        while let Some((ids, at, prefix)) = stack.last_mut() {
            let Some(&id) = ids.get(*at) else {
                stack.pop();
                continue;
            };
            *at += 1;
            if self.budget.cut {
                return;
            }
            let prefix = prefix.clone();
            let Some((ty, p)) = self.f.get(id) else {
                continue;
            };
            let known = matches!(
                ty,
                b"IFCPROPERTYSINGLEVALUE"
                    | b"IFCPROPERTYENUMERATEDVALUE"
                    | b"IFCPROPERTYBOUNDEDVALUE"
                    | b"IFCPROPERTYLISTVALUE"
                    | b"IFCPROPERTYTABLEVALUE"
                    | b"IFCPROPERTYREFERENCEVALUE"
                    | b"IFCCOMPLEXPROPERTY"
            );
            if !known || !self.budget.take(ENTRY_BYTES) {
                continue;
            }
            let own = self.text(p.first()).unwrap_or_default();
            if ty == b"IFCCOMPLEXPROPERTY" {
                if self.complex.insert(id) {
                    let name = format!("{prefix}{own}.");
                    stack.push((refs(p.get(3)), 0, name));
                }
                continue;
            }
            let name = format!("{prefix}{own}");
            let (value, unit) = match ty {
                b"IFCPROPERTYSINGLEVALUE" => {
                    let v = p.get(2);
                    (self.value(v), self.unit(p.get(3), v))
                }
                b"IFCPROPERTYENUMERATEDVALUE" | b"IFCPROPERTYLISTVALUE" => {
                    let v = p.get(2);
                    (self.value(v), self.unit(None, v))
                }
                b"IFCPROPERTYBOUNDEDVALUE" => {
                    // Lower to upper, and the set point when there is one.
                    let (upper, lower, point) = (p.get(2), p.get(3), p.get(5));
                    let mut text = match (
                        lower.filter(|v| !v.is_null()),
                        upper.filter(|v| !v.is_null()),
                    ) {
                        (Some(l), Some(u)) => {
                            format!("{} \u{2192} {}", self.value(Some(l)), self.value(Some(u)))
                        }
                        (Some(l), None) => format!("\u{2265} {}", self.value(Some(l))),
                        (None, Some(u)) => format!("\u{2264} {}", self.value(Some(u))),
                        (None, None) => String::new(),
                    };
                    if let Some(s) = point.filter(|v| !v.is_null()) {
                        let s = self.value(Some(s));
                        text = if text.is_empty() {
                            s
                        } else {
                            format!("{text} ({s})")
                        };
                    }
                    (text, self.unit(p.get(4), lower.or(upper)))
                }
                b"IFCPROPERTYTABLEVALUE" => {
                    let (defining, defined) = (refs_or_list(p.get(2)), refs_or_list(p.get(3)));
                    let rows: Vec<String> = defining
                        .iter()
                        .zip(&defined)
                        .map(|(a, b)| {
                            format!("{} \u{2192} {}", self.value(Some(a)), self.value(Some(b)))
                        })
                        .collect();
                    (rows.join("; "), String::new())
                }
                // `IfcPropertyReferenceValue`: what it points at.
                _ => (self.value(p.get(3)), String::new()),
            };
            // A value that did not fit is not an empty one: nothing is said
            // of the property. Its name's own part was counted when it was read.
            if self.budget.cut || !self.budget.take(prefix.len() + value.len() + unit.len()) {
                return;
            }
            out.push(Item { name, value, unit });
        }
    }

    /// The symbol of a property's unit: the one it names, else the project's
    /// for the measure its value is of.
    fn unit(&self, own: Option<&Value<'_>>, value: Option<&Value<'_>>) -> String {
        if let Some(u) = own.and_then(Value::id) {
            return unit_symbol(&self.f, u).unwrap_or_default();
        }
        let mut v = value;
        // A list is of one measure: its first value's.
        while let Some(Value::List(l)) = v {
            v = l.first();
        }
        match v {
            Some(Value::Typed(measure, _)) => measure_unit_type(measure)
                .and_then(|k| self.t.units.get(&k).cloned())
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    /// A value as text, within what is left: lists are joined with commas.
    fn value(&mut self, v: Option<&Value<'_>>) -> String {
        let mut out = String::new();
        if let Some(v) = v {
            self.write(v, &mut out);
        }
        out
    }

    fn write(&mut self, v: &Value<'_>, out: &mut String) {
        if self.budget.cut || out.len() > self.budget.left {
            self.budget.give_up();
            return;
        }
        match v {
            Value::Null | Value::Derived => {}
            Value::Int(i) => out.push_str(&i.to_string()),
            Value::Real(r) => out.push_str(&real(*r)),
            // Counted with the whole value, by the caller.
            Value::Str(raw) => {
                if let Some(s) = self.decode(raw) {
                    out.push_str(&s);
                }
            }
            Value::Enum(e) => match *e {
                b"T" => out.push_str("true"),
                b"F" => out.push_str("false"),
                b"U" => out.push_str("unknown"),
                other => out.push_str(&String::from_utf8_lossy(other)),
            },
            Value::Ref(id) => out.push_str(&self.reference(*id)),
            Value::Binary(_) => out.push_str("(binary)"),
            Value::Typed(_, inner) => self.write(inner, out),
            Value::List(l) => {
                for (i, item) in l.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    self.write(item, out);
                    if self.budget.cut {
                        return;
                    }
                }
            }
        }
    }

    /// What a reference points at: its class and its first text.
    fn reference(&self, id: u32) -> String {
        let Some((ty, p)) = self.f.get(id) else {
            return format!("#{id}");
        };
        let class = String::from_utf8_lossy(ty).into_owned();
        let name = p.iter().take(4).find_map(|v| match v {
            Value::Str(s) if !s.is_empty() && s.len() <= 256 => Some(decode_string(s)),
            _ => None,
        });
        match name {
            Some(n) => format!("{class} {n}"),
            None => class,
        }
    }
}

/// The values of a list parameter, owned.
fn refs_or_list<'a>(v: Option<&Value<'a>>) -> Vec<Value<'a>> {
    v.and_then(Value::list)
        .map(<[Value<'a>]>::to_vec)
        .unwrap_or_default()
}

/// A real as text: whole numbers with no point, the others as written.
fn real(r: f64) -> String {
    if !r.is_finite() {
        String::new()
    } else if r.fract() == 0.0 && r.abs() < 1e15 {
        format!("{}", r as i64)
    } else {
        format!("{r}")
    }
}

/// A quantity's value: a number, through its type.
fn number(v: &Value<'_>) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Real(r) => real(*r),
        Value::Typed(_, inner) => number(inner),
        _ => String::new(),
    }
}
