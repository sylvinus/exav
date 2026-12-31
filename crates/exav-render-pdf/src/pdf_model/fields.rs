//! Form fields (ISO 32000-2 12.7).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use super::{Bounds, Model, ObjectIdentifier, Raw, Read, Walk, lossy};
use crate::hayro::syntax::object::{Dict, Object};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    PushButton,
    CheckBox,
    Radio,
    ComboBox,
    ListBox,
    Signature,
    Unknown,
}

/// The value of a field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Value {
    #[default]
    None,
    Text(String),
    /// The state of a button, `Off` or an export value.
    Name(String),
    /// The selected options of a list box.
    List(Vec<String>),
}

/// An option of a combo or list box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub export: String,
    pub display: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Widget {
    pub annotation: Option<ObjectIdentifier>,
    pub page: Option<usize>,
    pub rect: Option<[f64; 4]>,
    /// The value the field has when a check box or radio button is on.
    pub export: Option<String>,
    /// The appearance state (`/AS`).
    pub state: Option<String>,
    pub da: Option<String>,
    pub quadding: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// The full name: the partial names from the root, with `.` between them.
    pub name: String,
    /// The name to show a person (`/TU`).
    pub label: Option<String>,
    /// The name for export (`/TM`).
    pub mapping: Option<String>,
    pub kind: FieldKind,
    /// `/Ff` as written (ISO 32000-2 tables 227 to 233).
    pub flags: u32,
    pub value: Value,
    pub default_value: Value,
    pub options: Vec<Choice>,
    /// Which of `options` the value is: those `/I` lists when they have its
    /// export values, which tells apart options that share one, else every
    /// option that has them.
    pub chosen: Vec<usize>,
    pub widgets: Vec<Widget>,
    /// The default appearance, a content stream fragment.
    pub da: Option<String>,
    /// 0 left, 1 centred, 2 right.
    pub quadding: i64,
    pub max_len: Option<u64>,
    /// Text in `max_len` equal cells.
    pub comb: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fields {
    pub fields: Vec<Field>,
    /// The viewer is asked to make the appearances from the values.
    pub need_appearances: bool,
    /// `/SigFlags`: bit 1 signatures exist, bit 2 append only.
    pub sig_flags: u32,
    /// Whether a field or a widget has additional actions (scripts).
    pub has_actions: bool,
    /// A signature field holds a signature.
    pub signed: bool,
}

/// What a field takes from the nodes above it. Each kid waiting to be read has
/// one, so what can be long is shared.
#[derive(Clone, Default)]
struct Inherited<'p> {
    name: Rc<str>,
    kind: Option<Rc<str>>,
    flags: Option<u32>,
    value: Option<Rc<Raw<'p>>>,
    default_value: Option<Rc<Raw<'p>>>,
    da: Option<Rc<str>>,
    quadding: Option<i64>,
    max_len: Option<u64>,
    options: Option<Rc<Raw<'p>>>,
}

impl<'p> Model<'p> {
    pub fn fields(&self, bounds: &Bounds) -> Read<Fields> {
        let mut walk = self.walk(bounds);
        let mut out = Fields::default();
        let Some(form) = walk.dict(&self.catalog(), b"AcroForm") else {
            return walk.done(out);
        };
        out.need_appearances = walk.bool(&form, b"NeedAppearances").unwrap_or(false);
        out.sig_flags = walk.integer(&form, b"SigFlags").unwrap_or(0) as u32;
        let top = Inherited {
            da: walk.text(&form, b"DA").map(Rc::from),
            quadding: walk.integer(&form, b"Q"),
            ..Default::default()
        };

        let mut seen = HashSet::new();
        let roots = walk.array(&form, b"Fields");
        let mut stack: Vec<(Raw<'p>, Inherited<'p>, usize)> = walk
            .members(roots)
            .into_iter()
            .rev()
            .map(|v| (v, top.clone(), 0))
            .collect();
        // Found when a widget names no page.
        let mut on_pages: Option<HashMap<ObjectIdentifier, usize>> = None;
        while let Some((value, mut from, depth)) = stack.pop() {
            if !walk.first_visit(&value, &mut seen) {
                continue;
            }
            let id = value.as_obj_ref().map(ObjectIdentifier::from);
            let Some(node) = walk.resolve(value).and_then(Object::into_dict) else {
                continue;
            };
            if let Some(part) = walk.text(&node, b"T") {
                // Each level repeats the names above it.
                if !walk.charge(from.name.len()) {
                    break;
                }
                from.name = if from.name.is_empty() {
                    part.into()
                } else {
                    format!("{}.{part}", from.name).into()
                };
            }
            from.kind = walk.name_string(&node, b"FT").map(Rc::from).or(from.kind);
            from.flags = walk.integer(&node, b"Ff").map(|f| f as u32).or(from.flags);
            from.value = node.get_raw(b"V").map(Rc::new).or(from.value);
            from.default_value = node.get_raw(b"DV").map(Rc::new).or(from.default_value);
            from.da = walk.text(&node, b"DA").map(Rc::from).or(from.da);
            from.quadding = walk.integer(&node, b"Q").or(from.quadding);
            from.max_len = walk
                .integer(&node, b"MaxLen")
                .and_then(|n| u64::try_from(n).ok())
                .or(from.max_len);
            from.options = node.get_raw(b"Opt").map(Rc::new).or(from.options);
            out.has_actions |= node.contains_key(b"AA");

            // A kid with a name is a field, one without is a widget.
            let kids = walk.array(&node, b"Kids");
            let has_kids = kids.is_some();
            let mut below = Vec::new();
            let mut widgets = Vec::new();
            let mut terminal = true;
            for kid in walk.members(kids) {
                let kid_id = kid.as_obj_ref().map(ObjectIdentifier::from);
                let copy = walk.copy(&kid);
                let Some(dict) = walk.resolve(copy).and_then(Object::into_dict) else {
                    continue;
                };
                if dict.contains_key(b"T") {
                    terminal = false;
                    if walk.depth(depth + 1) {
                        below.push((kid, from.clone(), depth + 1));
                    }
                } else if kid_id.is_none_or(|i| seen.insert(i)) {
                    widgets.push((kid_id, dict));
                } else {
                    walk.cut.loops = true;
                }
            }
            if !has_kids && (node.contains_key(b"Rect") || node.contains_key(b"Subtype")) {
                widgets.push((id, node.clone()));
            }
            stack.extend(below.into_iter().rev());
            if !terminal && widgets.is_empty() {
                continue;
            }
            if !walk.item() {
                break;
            }
            let field = self.field(&mut walk, &node, from, widgets, &mut on_pages, &mut out);
            out.fields.push(field);
        }
        walk.done(out)
    }

    fn field(
        &self,
        walk: &mut Walk<'p>,
        node: &Dict<'p>,
        from: Inherited<'p>,
        widgets: Vec<(Option<ObjectIdentifier>, Dict<'p>)>,
        on_pages: &mut Option<HashMap<ObjectIdentifier, usize>>,
        out: &mut Fields,
    ) -> Field {
        let flags = from.flags.unwrap_or(0);
        let bit = |n: u32| flags & (1 << (n - 1)) != 0;
        let kind = match from.kind.as_deref() {
            Some("Tx") => FieldKind::Text,
            Some("Btn") if bit(17) => FieldKind::PushButton,
            Some("Btn") if bit(16) => FieldKind::Radio,
            Some("Btn") => FieldKind::CheckBox,
            Some("Ch") if bit(18) => FieldKind::ComboBox,
            Some("Ch") => FieldKind::ListBox,
            Some("Sig") => FieldKind::Signature,
            _ => FieldKind::Unknown,
        };
        if kind == FieldKind::Signature {
            let signature = from.value.as_deref().map(|v| walk.copy(v));
            out.signed |= matches!(
                signature.and_then(|v| walk.resolve(v)),
                Some(Object::Dict(_))
            );
        }
        let mut options = Vec::new();
        let opt = entry(walk, from.options);
        for option in walk.members(opt.and_then(Object::into_array)) {
            let choice = match walk.resolve(option) {
                Some(Object::Array(pair)) => {
                    let mut pair = walk.members(Some(pair)).into_iter();
                    let mut next = || {
                        let v = pair.next()?;
                        let o = walk.resolve(v)?;
                        walk.text_or_stream(o)
                    };
                    let export = next().unwrap_or_default();
                    let display = next().unwrap_or_else(|| export.clone());
                    Choice { export, display }
                }
                Some(other) => {
                    let text = walk.text_or_stream(other).unwrap_or_default();
                    Choice {
                        export: text.clone(),
                        display: text,
                    }
                }
                None => continue,
            };
            options.push(choice);
        }
        let button = matches!(kind, FieldKind::CheckBox | FieldKind::Radio);
        let widgets = widgets
            .into_iter()
            .enumerate()
            .map(|(i, (annotation, dict))| {
                out.has_actions |= dict.contains_key(b"AA");
                let export = if button {
                    // With `/Opt`, the appearance states are only indices.
                    options
                        .get(i)
                        .map(|c| c.export.clone())
                        .or_else(|| self.on_state(walk, &dict))
                } else {
                    None
                };
                let page = dict
                    .get_ref(b"P")
                    .and_then(|r| self.page_ids.get(&r.into()).copied())
                    .or_else(|| {
                        let pages = on_pages.get_or_insert_with(|| self.annotation_pages(walk));
                        pages.get(&annotation?).copied()
                    });
                Widget {
                    annotation,
                    page,
                    rect: walk.rect(&dict, b"Rect"),
                    export,
                    state: walk.name_string(&dict, b"AS"),
                    da: walk
                        .text(&dict, b"DA")
                        .or_else(|| inherited_text(walk, &from.da)),
                    quadding: walk.integer(&dict, b"Q").or(from.quadding).unwrap_or(0),
                }
            })
            .collect();
        let value_of = value(walk, from.value);
        let indices = match kind {
            FieldKind::ComboBox | FieldKind::ListBox => walk.numbers(node, b"I"),
            _ => Vec::new(),
        };
        Field {
            name: from.name.as_ref().into(),
            label: walk.text(node, b"TU"),
            mapping: walk.text(node, b"TM"),
            kind,
            flags,
            chosen: chosen(&value_of, &options, &indices),
            value: value_of,
            default_value: value(walk, from.default_value),
            options,
            widgets,
            da: inherited_text(walk, &from.da),
            quadding: from.quadding.unwrap_or(0),
            max_len: from.max_len,
            comb: kind == FieldKind::Text && bit(25),
        }
    }

    /// The name of the normal appearance of a button that is not `Off`.
    fn on_state(&self, walk: &mut Walk<'p>, widget: &Dict<'p>) -> Option<String> {
        let ap = walk.dict(widget, b"AP")?;
        let normal = walk.dict(&ap, b"N")?;
        normal
            .keys()
            .filter(|k| k.as_ref() != b"Off")
            .map(|k| lossy(&k))
            .min()
    }

    /// The page of each annotation that is an object.
    fn annotation_pages(&self, walk: &mut Walk<'p>) -> HashMap<ObjectIdentifier, usize> {
        let mut out = HashMap::new();
        for page in 0..self.page_count() {
            let annots = self.page_dict(page).and_then(|p| walk.array(p, b"Annots"));
            for member in walk.members(annots) {
                if let Some(r) = member.as_obj_ref() {
                    out.entry(r.into()).or_insert(page);
                }
            }
        }
        out
    }
}

/// [`Field::chosen`], `indices` being the numbers of `/I`.
fn chosen(value: &Value, options: &[Choice], indices: &[f64]) -> Vec<usize> {
    let values: HashSet<&str> = match value {
        Value::Text(v) | Value::Name(v) => HashSet::from([v.as_str()]),
        Value::List(list) => list.iter().map(String::as_str).collect(),
        Value::None => return Vec::new(),
    };
    let listed: Option<BTreeMap<usize, &str>> = indices
        .iter()
        .map(|&i| {
            let i = (i >= 0.0).then_some(i as usize)?;
            Some((i, options.get(i)?.export.as_str()))
        })
        .collect();
    if let Some(listed) = listed
        && listed.values().copied().collect::<HashSet<_>>() == values
    {
        return listed.into_keys().collect();
    }
    let has = |(i, o): (usize, &Choice)| values.contains(o.export.as_str()).then_some(i);
    options.iter().enumerate().filter_map(has).collect()
}

/// A copy of an inherited string, charged as if it was read again.
fn inherited_text(walk: &mut Walk<'_>, text: &Option<Rc<str>>) -> Option<String> {
    let text = text.as_deref()?;
    walk.charge(text.len()).then(|| text.to_owned())
}

/// What an inherited entry is or names.
fn entry<'p>(walk: &mut Walk<'p>, value: Option<Rc<Raw<'p>>>) -> Option<Object<'p>> {
    let value = walk.copy(value.as_deref()?);
    walk.resolve(value)
}

fn value<'p>(walk: &mut Walk<'p>, value: Option<Rc<Raw<'p>>>) -> Value {
    match entry(walk, value) {
        Some(Object::Name(n)) => Value::Name(lossy(&n)),
        Some(Object::Array(a)) => Value::List(
            walk.members(Some(a))
                .into_iter()
                .filter_map(|v| {
                    let o = walk.resolve(v)?;
                    walk.text_or_stream(o)
                })
                .collect(),
        ),
        Some(other) => walk.text_or_stream(other).map_or(Value::None, Value::Text),
        None => Value::None,
    }
}
