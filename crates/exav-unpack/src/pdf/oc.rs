//! What decides whether optional content shows (ISO 32000-2 8.11), read once
//! for the model and for the interpreter (`hayro::interpret::ocg`).

use std::cell::Cell;
use std::collections::HashSet;

use super::ObjectIdentifier;
use crate::hayro::syntax::object::dict::keys::{
    AS, BASE_STATE, D, OCGS, OCMD, OFF, ON, P, TYPE, USAGE, VE,
};
use crate::hayro::syntax::object::{Array, Dict, MaybeRef, Name, Object};
use crate::hayro::syntax::xref::XRef;

/// The deepest nesting of a `/VE` expression read.
const MAX_EXPRESSION_DEPTH: u32 = 32;

/// The bytes of the dictionaries and arrays read, held to a bound: an object
/// named again is read again.
pub(crate) struct Reading {
    bytes: Cell<u64>,
    max: u64,
}

impl Reading {
    pub(crate) fn new(max: u64) -> Self {
        Self {
            bytes: Cell::new(0),
            max,
        }
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.get()
    }

    fn note(&self, data: &[u8]) {
        self.bytes
            .set(self.bytes.get().saturating_add(data.len() as u64));
    }

    fn over(&self) -> bool {
        self.bytes.get() > self.max
    }

    fn dict<'a>(&self, dict: &Dict<'a>, key: &[u8]) -> Option<Dict<'a>> {
        dict.get::<Dict<'a>>(key).inspect(|d| self.note(d.data()))
    }

    fn array<'a>(&self, dict: &Dict<'a>, key: &[u8]) -> Option<Array<'a>> {
        dict.get::<Array<'a>>(key).inspect(|a| self.note(a.data()))
    }
}

/// The `/P` of a membership dictionary: which groups must be on or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Policy {
    AllOn,
    AnyOn,
    AnyOff,
    AllOff,
}

/// The optional content something is in: one group, or what a membership
/// dictionary says of several.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Membership {
    Group(ObjectIdentifier),
    Policy(Policy, Vec<ObjectIdentifier>),
    And(Vec<Membership>),
    Or(Vec<Membership>),
    Not(Box<Membership>),
}

impl Membership {
    /// Whether it shows when the groups in `hidden` are off.
    pub fn visible(&self, hidden: &HashSet<ObjectIdentifier>) -> bool {
        self.visible_where(&|id| !hidden.contains(id))
    }

    /// Whether it shows when the groups on are those `on` says.
    pub fn visible_where(&self, on: &dyn Fn(&ObjectIdentifier) -> bool) -> bool {
        match self {
            Self::Group(id) => on(id),
            Self::Policy(_, groups) if groups.is_empty() => true,
            Self::Policy(Policy::AllOn, groups) => groups.iter().all(on),
            Self::Policy(Policy::AnyOn, groups) => groups.iter().any(on),
            Self::Policy(Policy::AnyOff, groups) => !groups.iter().all(on),
            Self::Policy(Policy::AllOff, groups) => !groups.iter().any(on),
            Self::And(parts) => parts.iter().all(|p| p.visible_where(on)),
            Self::Or(parts) => parts.iter().any(|p| p.visible_where(on)),
            Self::Not(part) => !part.visible_where(on),
        }
    }

    /// The groups and operators it is made of.
    pub fn size(&self) -> usize {
        match self {
            Self::Group(_) => 1,
            Self::Policy(_, groups) => 1 + groups.len(),
            Self::And(parts) | Self::Or(parts) => 1 + parts.iter().map(Self::size).sum::<usize>(),
            Self::Not(part) => 1 + part.size(),
        }
    }

    /// The value of an `/OC` entry: a group or a membership dictionary.
    pub(crate) fn read<'a>(
        value: MaybeRef<Object<'a>>,
        xref: &'a XRef<'a>,
        reading: &Reading,
    ) -> Option<Self> {
        let id = value.as_obj_ref().map(ObjectIdentifier::from);
        let dict = match value {
            MaybeRef::Ref(r) => xref.get::<Dict<'a>>(r.into())?,
            MaybeRef::NotRef(o) => o.into_dict()?,
        };
        reading.note(dict.data());
        match dict.get::<Name<'_>>(TYPE).as_deref() {
            Some(OCMD) => Some(Self::of_dictionary(&dict, reading)),
            _ => id.map(Self::Group),
        }
    }

    /// A membership dictionary: its `/VE` when that reads, within the bound,
    /// else `/P` over `/OCGs`.
    pub(crate) fn of_dictionary(ocmd: &Dict<'_>, reading: &Reading) -> Self {
        if let Some(expression) = reading.array(ocmd, VE)
            && let Some(read) = expression_of(
                &expression,
                ocmd.ctx().xref(),
                reading,
                0,
                &mut HashSet::new(),
            )
        {
            return read;
        }
        let policy = match ocmd.get::<Name<'_>>(P).as_deref() {
            Some(b"AllOn") => Policy::AllOn,
            Some(b"AnyOff") => Policy::AnyOff,
            Some(b"AllOff") => Policy::AllOff,
            _ => Policy::AnyOn,
        };
        let mut groups = Vec::new();
        if let Some(array) = reading.array(ocmd, OCGS) {
            groups.extend(
                array
                    .raw_iter()
                    .filter_map(|m| m.as_obj_ref().map(ObjectIdentifier::from)),
            );
        } else if let Some(one) = ocmd.get_ref(OCGS) {
            groups.push(one.into());
        }
        Self::Policy(policy, groups)
    }
}

/// `[/And e1 e2 ...]`, `[/Or ...]` or `[/Not e]`, an operand being a group or
/// an expression. `seen` holds the arrays read: one named twice, as in a loop,
/// makes the expression unreadable.
fn expression_of<'a>(
    array: &Array<'a>,
    xref: &'a XRef<'a>,
    reading: &Reading,
    depth: u32,
    seen: &mut HashSet<ObjectIdentifier>,
) -> Option<Membership> {
    if depth > MAX_EXPRESSION_DEPTH {
        return None;
    }
    let mut members = array.raw_iter();
    let operator = match members.next()? {
        MaybeRef::NotRef(Object::Name(n)) => n,
        _ => return None,
    };
    let mut parts = Vec::new();
    for member in members {
        if reading.over() {
            return None;
        }
        let id = member.as_obj_ref().map(ObjectIdentifier::from);
        let object = match member {
            MaybeRef::Ref(r) => xref.get::<Object<'a>>(r.into())?,
            MaybeRef::NotRef(o) => o,
        };
        match object {
            Object::Array(inner) => {
                if id.is_some_and(|id| !seen.insert(id)) {
                    return None;
                }
                reading.note(inner.data());
                parts.push(expression_of(&inner, xref, reading, depth + 1, seen)?);
            }
            Object::Dict(group) => {
                reading.note(group.data());
                parts.push(Membership::Group(id?));
            }
            _ => return None,
        }
    }
    match operator.as_ref() {
        b"And" => Some(Membership::And(parts)),
        b"Or" => Some(Membership::Or(parts)),
        b"Not" if parts.len() == 1 => Some(Membership::Not(Box::new(parts.pop()?))),
        _ => None,
    }
}

/// What a state is asked for: the `/Event` of `/AS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    View,
    Print,
}

/// The groups of `/OCProperties` that are off by default for `event`:
/// `/BaseState`, `/ON` and `/OFF` of the default configuration, then what its
/// `/AS` takes from the usage of each group, then every group of `/OCGs` whose
/// usage says off. What is left when the bound is reached is not read.
pub(crate) fn hidden_by_default(
    properties: &Dict<'_>,
    event: Event,
    reading: &Reading,
) -> HashSet<ObjectIdentifier> {
    let mut hidden = HashSet::new();
    let Some(config) = properties.get::<Dict<'_>>(D) else {
        return hidden;
    };
    let refs = |array: Option<Array<'_>>| -> Vec<ObjectIdentifier> {
        array
            .iter()
            .flat_map(|a| a.raw_iter())
            .filter_map(|m| m.as_obj_ref().map(Into::into))
            .collect()
    };
    if config.get::<Name<'_>>(BASE_STATE).as_deref() == Some(b"OFF") {
        hidden.extend(refs(properties.get(OCGS)));
    }
    for id in refs(config.get(ON)) {
        hidden.remove(&id);
    }
    hidden.extend(refs(config.get(OFF)));

    let (wanted, own): (&[u8], _) = match event {
        Event::View => (b"View", [true, false, false]),
        Event::Print => (b"Print", [false, true, false]),
    };
    let applications = config.get::<Array<'_>>(AS);
    // An array of groups that many entries name is read once for each set of
    // categories.
    let mut done = HashSet::new();
    for entry in applications
        .iter()
        .flat_map(|a| a.filter_iter::<Dict<'_>>())
    {
        reading.note(entry.data());
        if reading.over() {
            break;
        }
        if entry.get::<Name<'_>>(b"Event").as_deref() != Some(wanted) {
            continue;
        }
        // The categories that say a state without knowing the zoom, the
        // language or the user. Of `/View` and `/Print`, only the event's own:
        // a watermark shown and not printed has both named for each event.
        let mut categories = [false; 3];
        for category in reading
            .array(&entry, b"Category")
            .iter()
            .flat_map(|a| a.filter_iter::<Name<'_>>())
        {
            match category.as_ref() {
                b"View" => categories[0] = own[0],
                b"Print" => categories[1] = own[1],
                b"Export" => categories[2] = true,
                _ => {}
            }
        }
        if let Some(r) = entry.get_ref(OCGS)
            && !done.insert((r.obj_number, categories))
        {
            continue;
        }
        let Some(groups) = reading.array(&entry, OCGS) else {
            continue;
        };
        for id in refs(Some(groups)) {
            if reading.over() {
                break;
            }
            match usage_state(properties, id, categories, reading) {
                Some(true) => {
                    hidden.remove(&id);
                }
                Some(false) => {
                    hidden.insert(id);
                }
                None => {}
            }
        }
    }
    // Not the standard, but Firefox and Chrome: a group whose own usage says off
    // is hidden whether `/AS` names it or not.
    let mut seen = HashSet::new();
    for id in refs(properties.get(OCGS)) {
        if reading.over() {
            break;
        }
        if seen.insert(id) && usage_state(properties, id, own, reading) == Some(false) {
            hidden.insert(id);
        }
    }
    hidden
}

/// What the `/Usage` of a group says for the categories: off if one says off,
/// else on if one says on.
fn usage_state(
    properties: &Dict<'_>,
    group: ObjectIdentifier,
    categories: [bool; 3],
    reading: &Reading,
) -> Option<bool> {
    let group = properties.ctx().xref().get::<Dict<'_>>(group)?;
    reading.note(group.data());
    let usage = reading.dict(&group, USAGE)?;
    let mut state = None;
    for (wanted, category, key) in [
        (categories[0], &b"View"[..], &b"ViewState"[..]),
        (categories[1], b"Print", b"PrintState"),
        (categories[2], b"Export", b"ExportState"),
    ] {
        if !wanted {
            continue;
        }
        match reading
            .dict(&usage, category)
            .and_then(|d| d.get::<Name<'_>>(key))
            .as_deref()
        {
            Some(b"OFF") => return Some(false),
            Some(b"ON") => state = Some(true),
            _ => {}
        }
    }
    state
}
