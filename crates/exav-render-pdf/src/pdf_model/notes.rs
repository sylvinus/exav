//! The annotations of a page that hold something to read: notes, markup and
//! attached files (ISO 32000-2 12.5).

use super::Membership;
use super::links::file_name;
use super::{Bounds, DateTime, Model, ObjectIdentifier, Read, Walk};
use crate::hayro::syntax::object::{Dict, Object};

#[derive(Clone, Debug, PartialEq)]
pub struct Attachment {
    pub name: String,
    pub description: Option<String>,
    /// The size the file declares for it.
    pub size: Option<u64>,
    /// The embedded file's stream.
    pub stream: Option<ObjectIdentifier>,
}

/// A markup annotation.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub annotation: Option<ObjectIdentifier>,
    /// `Text`, `Highlight`, `FileAttachment` and the others.
    pub subtype: String,
    pub rect: Option<[f64; 4]>,
    pub author: Option<String>,
    pub contents: Option<String>,
    pub subject: Option<String>,
    /// When it was last changed, else when it was made.
    pub date: Option<DateTime>,
    /// The annotation this one answers or groups with.
    pub in_reply_to: Option<ObjectIdentifier>,
    /// `true`: grouped with it (`/RT /Group`), not a reply.
    pub grouped: bool,
    /// The state a reply sets (`Accepted`, `Marked`), and its model.
    pub state: Option<String>,
    pub state_model: Option<String>,
    /// Where its popup goes, and whether it starts open.
    pub popup: Option<[f64; 4]>,
    pub open: bool,
    /// Red, green and blue, or gray, or CMYK, as written.
    pub color: Vec<f64>,
    pub attachment: Option<Attachment>,
    pub layer: Option<Membership>,
    /// Flagged `Hidden` or `NoView`. Programs flag replies so, which are not
    /// drawn, while a note itself is then not meant to be seen.
    pub not_viewed: bool,
    /// It stays upright on a turned page: a `Text` note, or one flagged
    /// `NoRotate`.
    pub no_rotate: bool,
}

/// `Hidden` and `NoView`, of an annotation's `/F`.
const NOT_VIEWED: i64 = 2 | 32;

const MARKUP: &[&[u8]] = &[
    b"Text",
    b"FreeText",
    b"Line",
    b"Square",
    b"Circle",
    b"Polygon",
    b"PolyLine",
    b"Highlight",
    b"Underline",
    b"Squiggly",
    b"StrikeOut",
    b"Stamp",
    b"Caret",
    b"Ink",
    b"FileAttachment",
    b"Sound",
    b"Redact",
];

/// The link annotations of a page, for the text reader.
#[cfg(feature = "text-pdf")]
pub(crate) fn link_annotations<'p>(page: &Dict<'p>) -> impl Iterator<Item = Dict<'p>> + use<'p> {
    use crate::hayro::syntax::object::{Array, Name};
    page.get::<Array<'p>>(b"Annots")
        .into_iter()
        .flat_map(|a| a.filter_iter::<Dict<'p>>())
        .take_while(|a| !a.ctx().xref().counters().is_spent())
        .filter(|a| {
            a.get::<Name<'_>>(b"Subtype")
                .is_some_and(|n| &*n == b"Link")
        })
}

impl<'p> Model<'p> {
    pub(super) fn page_annotations(
        &self,
        walk: &mut Walk<'p>,
        page: usize,
    ) -> Vec<(Option<ObjectIdentifier>, Dict<'p>)> {
        let Some(array) = self.page_dict(page).and_then(|p| walk.array(p, b"Annots")) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for member in array.raw_iter() {
            if !walk.item() {
                break;
            }
            let id = member.as_obj_ref().map(Into::into);
            if let Some(dict) = walk.resolve(member).and_then(|o| o.into_dict()) {
                out.push((id, dict));
            }
        }
        out
    }

    /// The notes of page `page`, from 0, in the order of its annotations.
    pub fn notes(&self, page: usize, bounds: &Bounds) -> Read<Vec<Note>> {
        let mut walk = self.walk(bounds);
        let mut out = Vec::new();
        for (annotation, dict) in self.page_annotations(&mut walk, page) {
            let Some(subtype) = walk.name(&dict, b"Subtype") else {
                continue;
            };
            if !MARKUP.contains(&subtype.as_ref()) {
                continue;
            }
            let contents = walk.text(&dict, b"Contents");
            let author = walk.text(&dict, b"T");
            let attachment = walk
                .get(&dict, b"FS")
                .and_then(|spec| file_specification(&mut walk, spec));
            let is_text = subtype.as_ref() == b"Text";
            if !is_text
                && attachment.is_none()
                && author.is_none()
                && contents.as_ref().is_none_or(String::is_empty)
            {
                continue;
            }
            let date = [b"M".as_slice(), b"CreationDate"]
                .into_iter()
                .find_map(|k| DateTime::from_bytes(&walk.pdf_string(&dict, k)?));
            let popup = walk.dict(&dict, b"Popup");
            let open = walk
                .bool(&dict, b"Open")
                .or_else(|| walk.bool(popup.as_ref()?, b"Open"))
                .unwrap_or(false);
            out.push(Note {
                annotation,
                subtype: super::lossy(&subtype),
                rect: walk.rect(&dict, b"Rect"),
                author,
                contents,
                subject: walk.text(&dict, b"Subj"),
                date,
                in_reply_to: dict.get_ref(b"IRT").map(Into::into),
                grouped: walk.name(&dict, b"RT").as_deref() == Some(b"Group"),
                state: walk.text(&dict, b"State"),
                state_model: walk.text(&dict, b"StateModel"),
                popup: popup.and_then(|p| walk.rect(&p, b"Rect")),
                open,
                color: walk.numbers(&dict, b"C"),
                attachment,
                layer: self.layer_of(&mut walk, &dict),
                not_viewed: walk.integer(&dict, b"F").unwrap_or(0) & NOT_VIEWED != 0,
                // A note behaves as NoRotate whatever its flags say (ISO
                // 32000-1, 12.5.6.4).
                no_rotate: is_text
                    || walk.integer(&dict, b"F").unwrap_or(0) & super::NO_ROTATE != 0,
            });
        }
        walk.done(out)
    }

    /// The files of the document's list (`/Names /EmbeddedFiles`, ISO 32000-2
    /// 7.11.4), in the order written. Those of annotations come with
    /// [`Model::notes`].
    pub fn attachments(&self, bounds: &Bounds) -> Read<Vec<Attachment>> {
        let mut walk = self.walk(bounds);
        let mut out = Vec::new();
        let catalog = self.catalog();
        if let Some(root) = walk
            .dict(&catalog, b"Names")
            .and_then(|names| walk.dict(&names, b"EmbeddedFiles"))
        {
            walk.tree(root, None, b"Names", |walk, _, value| {
                if let Some(spec) = walk.resolve(value) {
                    out.extend(file_specification(walk, spec));
                }
                true
            });
        }
        walk.done(out)
    }
}

/// What a file specification says. `None`: it has neither a name nor a stream.
fn file_specification<'p>(walk: &mut Walk<'p>, spec: Object<'p>) -> Option<Attachment> {
    let dict = match &spec {
        Object::Dict(d) => Some(d.clone()),
        _ => None,
    };
    let name = file_name(walk, spec);
    let mut out = Attachment {
        name: String::new(),
        description: None,
        size: None,
        stream: None,
    };
    if let Some(dict) = dict {
        out.description = walk.text(&dict, b"Desc");
        if let Some(files) = walk.dict(&dict, b"EF") {
            let key: &[u8] = if files.contains_key(b"UF") {
                b"UF"
            } else {
                b"F"
            };
            out.stream = files.get_ref(key).map(Into::into);
            out.size = walk
                .stream(&files, key)
                .and_then(|s| walk.dict(s.dict(), b"Params"))
                .and_then(|p| walk.integer(&p, b"Size"))
                .and_then(|n| u64::try_from(n).ok());
        }
    }
    if name.is_none() && out.stream.is_none() {
        return None;
    }
    out.name = name.unwrap_or_default();
    Some(out)
}
