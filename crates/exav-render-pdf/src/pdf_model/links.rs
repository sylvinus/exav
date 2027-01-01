//! Links, actions and destinations (ISO 32000-2 12.3.2, 12.5.6.5 and 12.6).

use super::Membership;
use super::oc::read_membership;
use super::{Bounds, Model, ObjectExt, ObjectIdentifier, Read, Walk, lossy, text};
use crate::hayro::syntax::object::{Dict, MaybeRef, Object};

/// How a destination shows its page (ISO 32000-2 table 149). Coordinates are
/// those of the page's user space; `None` keeps the reader's current value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fit {
    Xyz {
        left: Option<f64>,
        top: Option<f64>,
        zoom: Option<f64>,
    },
    Fit,
    FitH {
        top: Option<f64>,
    },
    FitV {
        left: Option<f64>,
    },
    FitR {
        left: f64,
        bottom: f64,
        right: f64,
        top: f64,
    },
    FitB,
    FitBH {
        top: Option<f64>,
    },
    FitBV {
        left: Option<f64>,
    },
}

/// A place in a document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Destination {
    /// The page, from 0. `None`: not found, or a name of another document.
    pub page: Option<usize>,
    /// `None` when the destination does not say.
    pub fit: Option<Fit>,
    /// The name it was given by.
    pub name: Option<String>,
}

/// What a link or an outline entry does.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// A URI, resolved against the document's base; `mailto:` is one.
    Uri { uri: String, is_map: bool },
    /// A place in this document.
    GoTo(Destination),
    /// A place in another file.
    GoToRemote {
        file: String,
        dest: Destination,
        new_window: Option<bool>,
    },
    /// `NextPage`, `PrevPage`, `FirstPage`, `LastPage` and others.
    Named(String),
    /// Any other action, by its `/S` name: `JavaScript`, `Launch`,
    /// `SubmitForm`. Its content is not reported.
    Other(String),
}

/// A link annotation of a page.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    /// The annotation object, when it is one of its own.
    pub annotation: Option<ObjectIdentifier>,
    /// `[left, bottom, right, top]` in user space.
    pub rect: [f64; 4],
    /// The `/QuadPoints`, four corners each as written; empty: `rect` alone.
    pub quads: Vec<[f64; 8]>,
    pub action: Option<Action>,
    /// The optional content the link is in.
    pub layer: Option<Membership>,
    /// Flagged `NoRotate`: it stays upright on a turned page.
    pub no_rotate: bool,
}

impl<'p> Model<'p> {
    /// The links of page `page`, from 0.
    pub fn links(&self, page: usize, bounds: &Bounds) -> Read<Vec<Link>> {
        let mut walk = self.walk(bounds);
        let mut out = Vec::new();
        let base = self.uri_base(&mut walk);
        for (annotation, dict) in self.page_annotations(&mut walk, page) {
            if walk.name(&dict, b"Subtype").as_deref() != Some(b"Link") {
                continue;
            }
            let Some(rect) = walk.rect(&dict, b"Rect") else {
                continue;
            };
            let quads = walk
                .numbers(&dict, b"QuadPoints")
                .as_chunks::<8>()
                .0
                .to_vec();
            let action = match walk.dict(&dict, b"A") {
                Some(action) => self.action(&mut walk, &action, &base),
                None => walk
                    .get(&dict, b"Dest")
                    .map(|d| Action::GoTo(self.destination_of(&mut walk, d, false))),
            };
            out.push(Link {
                annotation,
                rect,
                quads,
                action,
                layer: self.layer_of(&mut walk, &dict),
                no_rotate: walk.integer(&dict, b"F").unwrap_or(0) & super::NO_ROTATE != 0,
            });
        }
        walk.done(out)
    }

    /// The destination of a name, from the `/Dests` name tree or dictionary.
    pub fn named_destination(&self, name: &[u8], bounds: &Bounds) -> Read<Option<Destination>> {
        let mut walk = self.walk(bounds);
        let found = self
            .lookup_destination(&mut walk, name, false)
            .map(|d| self.destination_value(&mut walk, d, false));
        walk.done(found)
    }

    pub(super) fn layer_of(&self, walk: &mut Walk<'p>, dict: &Dict<'p>) -> Option<Membership> {
        let oc = dict.get_raw::<Object<'p>>(b"OC")?;
        let membership = walk.counted(|reading| read_membership(oc, self.xref, reading))?;
        walk.charge(membership.size() * size_of::<ObjectIdentifier>());
        Some(membership)
    }

    pub(super) fn uri_base(&self, walk: &mut Walk<'p>) -> Option<String> {
        let uri = walk.dict(&self.catalog(), b"URI")?;
        Some(uri_text(&walk.pdf_string(&uri, b"Base")?))
    }

    pub(super) fn action(
        &self,
        walk: &mut Walk<'p>,
        action: &Dict<'p>,
        base: &Option<String>,
    ) -> Option<Action> {
        let kind = walk.name_string(action, b"S")?;
        Some(match kind.as_str() {
            "URI" => {
                let uri = uri_text(&walk.pdf_string(action, b"URI")?);
                let uri = match base {
                    Some(base) => resolve_uri(base, &uri),
                    None => uri,
                };
                // Each copy of the base is read again.
                walk.charge(uri.len());
                Action::Uri {
                    uri,
                    is_map: walk.bool(action, b"IsMap").unwrap_or(false),
                }
            }
            "GoTo" => {
                let d = walk.get(action, b"D")?;
                Action::GoTo(self.destination_of(walk, d, false))
            }
            "GoToR" => {
                let file = walk.get(action, b"F")?;
                let file = file_name(walk, file)?;
                let dest = walk
                    .get(action, b"D")
                    .map(|d| self.destination_of(walk, d, true))
                    .unwrap_or_default();
                Action::GoToRemote {
                    file,
                    dest,
                    new_window: walk.bool(action, b"NewWindow"),
                }
            }
            "Named" => Action::Named(walk.name_string(action, b"N")?),
            _ => Action::Other(kind),
        })
    }

    /// A destination as an action or an annotation gives it: a name, a string
    /// or an array.
    pub(super) fn destination_of(
        &self,
        walk: &mut Walk<'p>,
        value: Object<'p>,
        remote: bool,
    ) -> Destination {
        let name = match &value {
            Object::String(s) => Some((s.to_vec(), text::decode(s), false)),
            Object::Name(n) => Some((n.to_vec(), lossy(n), true)),
            _ => None,
        };
        let Some((key, shown, is_name)) = name else {
            return self.destination_value(walk, value, remote);
        };
        let mut out = match (!remote)
            .then(|| self.lookup_destination(walk, &key, is_name))
            .flatten()
        {
            Some(found) => self.destination_value(walk, found, false),
            None => Destination::default(),
        };
        out.name = Some(shown);
        out
    }

    /// The array of a destination, or the `/D` of a dictionary holding it.
    fn destination_value(
        &self,
        walk: &mut Walk<'p>,
        value: Object<'p>,
        remote: bool,
    ) -> Destination {
        let array = match value {
            Object::Array(a) => Some(a),
            other => other
                .into_dict_or_stream_dict()
                .and_then(|d| walk.array(&d, b"D")),
        };
        let mut items = array.iter().flat_map(|a| a.raw_iter()).take(6);
        let mut out = Destination::default();
        let Some(first) = items.next() else {
            return out;
        };
        out.page = match first {
            MaybeRef::Ref(r) if !remote => self.page_ids.get(&r.into()).copied(),
            // Another file's pages are numbers.
            MaybeRef::Ref(_) => None,
            MaybeRef::NotRef(o) => o
                .into_number()
                .and_then(|n| usize::try_from(n.as_i64()).ok()),
        };
        let Some(kind) = items
            .next()
            .and_then(|v| walk.resolve(v))
            .and_then(Object::into_name)
        else {
            return out;
        };
        let args: Vec<Option<f64>> = items
            .map(|v| Some(walk.resolve(v)?.into_number()?.as_f64()))
            .collect();
        let arg = |i: usize| args.get(i).copied().flatten();
        out.fit = match kind.as_ref() {
            b"XYZ" => Some(Fit::Xyz {
                left: arg(0),
                top: arg(1),
                zoom: arg(2).filter(|&z| z != 0.0),
            }),
            b"Fit" => Some(Fit::Fit),
            b"FitH" => Some(Fit::FitH { top: arg(0) }),
            b"FitV" => Some(Fit::FitV { left: arg(0) }),
            b"FitR" => match (arg(0), arg(1), arg(2), arg(3)) {
                (Some(left), Some(bottom), Some(right), Some(top)) => Some(Fit::FitR {
                    left,
                    bottom,
                    right,
                    top,
                }),
                _ => None,
            },
            b"FitB" => Some(Fit::FitB),
            b"FitBH" => Some(Fit::FitBH { top: arg(0) }),
            b"FitBV" => Some(Fit::FitBV { left: arg(0) }),
            _ => None,
        };
        out
    }

    /// A string names an entry of the name tree and a name one of the older
    /// `/Dests` dictionary; each is looked for in the other too.
    fn lookup_destination(
        &self,
        walk: &mut Walk<'p>,
        key: &[u8],
        dictionary_first: bool,
    ) -> Option<Object<'p>> {
        let catalog = self.catalog();
        for dictionary in [dictionary_first, !dictionary_first] {
            let found = if dictionary {
                walk.dict(&catalog, b"Dests")
                    .and_then(|d| walk.get(&d, key))
            } else {
                walk.dict(&catalog, b"Names")
                    .and_then(|n| walk.dict(&n, b"Dests"))
                    .and_then(|tree| walk.name_lookup(tree, key))
                    .and_then(|v| walk.resolve(v))
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }
}

/// The file a file specification names (ISO 32000-2 7.11).
pub(super) fn file_name<'p>(walk: &mut Walk<'p>, spec: Object<'p>) -> Option<String> {
    match spec {
        Object::String(s) => Some(text::decode(&s)),
        other => {
            let d = other.into_dict_or_stream_dict()?;
            walk.text(&d, b"UF").or_else(|| walk.text(&d, b"F"))
        }
    }
}

/// A URI is ASCII by the standard; files write UTF-8 and UTF-16 too.
fn uri_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) if !bytes.starts_with(&[0xef, 0xbb, 0xbf]) => s.to_owned(),
        _ => text::decode(bytes),
    }
}

fn scheme(uri: &str) -> Option<&str> {
    let (scheme, _) = uri.split_once(':')?;
    let mut chars = scheme.chars();
    (chars.next()?.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)))
    .then_some(scheme)
}

/// A relative URI against the document's base, as RFC 3986 section 5 does.
pub(super) fn resolve_uri(base: &str, uri: &str) -> String {
    let Some(base_scheme) = scheme(base) else {
        return uri.to_owned();
    };
    if scheme(uri).is_some() || uri.is_empty() {
        return uri.to_owned();
    }
    if uri.starts_with("//") {
        return format!("{base_scheme}:{uri}");
    }
    // Where the path starts: after the authority, or after the scheme.
    let after = base_scheme.len() + 1;
    let start = match base[after..].strip_prefix("//") {
        Some(rest) => after + 2 + rest.find(['/', '?', '#']).unwrap_or(rest.len()),
        None => after,
    };
    let fragment = base.find('#').unwrap_or(base.len()).max(start);
    let query = base[..fragment].find('?').unwrap_or(fragment).max(start);
    if uri.starts_with('#') {
        return format!("{}{uri}", &base[..fragment]);
    }
    if uri.starts_with('?') {
        return format!("{}{uri}", &base[..query]);
    }
    let cut = uri.find(['?', '#']).unwrap_or(uri.len());
    let (path, rest) = uri.split_at(cut);
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else {
        let dir = &base[start..query];
        match dir.rfind('/') {
            Some(at) => format!("{}{path}", &dir[..=at]),
            None if start > after => format!("/{path}"),
            None => path.to_owned(),
        }
    };
    format!("{}{}{rest}", &base[..start], without_dot_segments(&joined))
}

fn without_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut segments = path.split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." | ".." => {
                // The empty first segment is the root.
                if segment == ".." && out.len() > usize::from(out.first() == Some(&"")) {
                    out.pop();
                }
                if last {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    out.join("/")
}
