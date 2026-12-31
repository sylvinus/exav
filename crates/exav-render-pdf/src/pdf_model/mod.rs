//! What a PDF says about itself, as data: links and destinations, the outline,
//! page labels, layers, notes, form fields, the structure tree and the facts of
//! the document. It reads the objects the parser of [`crate::hayro`] hands over
//! and draws nothing. Scripts, launch targets and links are reported, never run
//! or opened.
//!
//! ```no_run
//! use exav_render_pdf::pdf_model::{self, Bounds, Model};
//!
//! let data = std::fs::read("file.pdf")?;
//! let doc = pdf_model::open(&data, "", Some(256 << 20))?;
//! let model = Model::new(&doc);
//! let outline = model.outline(&Bounds::default());
//! println!("{} entries, cut: {:?}", outline.value.len(), outline.cut);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Every method takes [`Bounds`] and says in [`Read::cut`] what it left out.
//! Trees come back as flat lists, so that neither reading nor dropping one
//! recurses. A panic in the parser is not caught here.

mod appearance;
mod document;
mod fields;
mod labels;
mod layers;
mod links;
mod notes;
pub(crate) mod oc;
mod outline;
mod structure;
#[cfg(test)]
mod tests;
mod text;
mod trees;

use std::collections::{HashMap, HashSet};

use crate::hayro::syntax::object::{
    Array, Dict, MaybeRef, Name, Object, Stream, String as PdfString,
};
use crate::hayro::syntax::page::Pages;
use crate::hayro::syntax::xref::XRef;

pub use crate::hayro::syntax::object::{DateTime, ObjectIdentifier};
pub use crate::hayro::syntax::{LoadPdfError, Pdf};
pub use appearance::{Canvas, Code, Paint, TextFont, draw_appearance};
pub use document::{Info, ViewerPreferences};
pub use fields::{Choice, Field, FieldKind, Fields, Value, Widget};
pub use labels::{LabelRange, LabelStyle, Labels};
pub use layers::{Layer, Layers, OrderEntry, OrderItem};
pub use links::{Action, Destination, Fit, Link};
#[cfg(feature = "text-pdf")]
pub(crate) use notes::link_annotations;
pub use notes::{Attachment, Note};
pub use oc::{Membership, Policy};
pub use outline::OutlineItem;
pub use structure::{CellScope, Element, Kid, Structure, TableAttributes};
pub use text::decode as decode_text_string;

/// `NoRotate`, of an annotation's `/F`.
const NO_ROTATE: i64 = 16;

/// Opens a PDF for [`Model`]. A stream, and so a text stream of a form value,
/// decodes to at most `max_decoded` bytes (`None`: no bound).
pub fn open<'d>(
    data: &'d [u8],
    password: &str,
    max_decoded: Option<u64>,
) -> Result<Pdf<'d>, LoadPdfError> {
    Pdf::new_with_password(data, password, max_decoded)
}

/// Glyphs on one line further apart than this, in ems, have a space between
/// them.
pub const SPACE_GAP: f64 = 0.12;
/// Glyphs whose baselines differ by more than this, in ems, are on two lines.
pub const LINE_GAP: f64 = 0.5;

/// What one call may read. `None` is no bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Entries looked at: tree nodes, list members, those skipped included.
    pub max_items: Option<usize>,
    /// Levels of a tree below its root.
    pub max_depth: Option<usize>,
    /// Bytes of the dictionaries, arrays and strings read, counted each time
    /// one is read: an object named many times costs each time.
    pub max_bytes: Option<u64>,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            max_items: Some(100_000),
            max_depth: Some(64),
            max_bytes: Some(64 << 20),
        }
    }
}

impl Bounds {
    /// No bound at all.
    pub const NONE: Self = Self {
        max_items: None,
        max_depth: None,
        max_bytes: None,
    };
}

/// What a result does not hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cut {
    /// [`Bounds::max_items`] was reached.
    pub items: bool,
    /// Something deeper than [`Bounds::max_depth`] was left out.
    pub depth: bool,
    /// [`Bounds::max_bytes`] was reached.
    pub bytes: bool,
    /// A node of a tree named one already read, which was not read again.
    pub loops: bool,
}

impl Cut {
    pub fn any(&self) -> bool {
        self.items || self.depth || self.bytes || self.loops
    }
}

/// A result and what it lacks.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Read<T> {
    pub value: T,
    pub cut: Cut,
}

/// An opened document. Its methods are in the modules of what they read.
pub struct Model<'p> {
    pdf: &'p Pdf<'p>,
    xref: &'p XRef<'p>,
    pages: Pages<'p>,
    page_ids: HashMap<ObjectIdentifier, usize>,
}

impl<'p> Model<'p> {
    pub fn new(pdf: &'p Pdf<'p>) -> Self {
        let pages = pdf.pages();
        // Of a page shown several times, the first is what a link goes to.
        let page_ids = (0..pages.count())
            .rev()
            .filter_map(|i| Some((pages.shown(i)?.raw().obj_id()?, i)))
            .collect();
        Self {
            pdf,
            xref: pdf.xref(),
            pages,
            page_ids,
        }
    }

    pub fn page_count(&self) -> usize {
        self.pages.count()
    }

    fn catalog(&self) -> Dict<'p> {
        self.xref
            .get::<Dict<'p>>(self.xref.root_id())
            .unwrap_or_default()
    }

    fn page_dict(&self, page: usize) -> Option<&Dict<'p>> {
        self.pages.shown(page).map(|p| p.raw())
    }

    fn walk(&self, bounds: &Bounds) -> Walk<'p> {
        Walk {
            xref: self.xref,
            bounds: *bounds,
            items: 0,
            bytes: 0,
            cut: Cut::default(),
        }
    }
}

/// A value as written: an object, or a reference to one.
type Raw<'p> = MaybeRef<Object<'p>>;

/// The bounds of one call and what they have cut.
struct Walk<'p> {
    xref: &'p XRef<'p>,
    bounds: Bounds,
    items: usize,
    bytes: u64,
    cut: Cut,
}

impl<'p> Walk<'p> {
    fn done<T>(&self, value: T) -> Read<T> {
        Read {
            value,
            cut: self.cut,
        }
    }

    /// Counts one entry. `false`: a bound is reached, and it is not to be read.
    fn item(&mut self) -> bool {
        if self.cut.bytes {
            return false;
        }
        if self.bounds.max_items.is_some_and(|max| self.items >= max) {
            self.cut.items = true;
            return false;
        }
        self.items += 1;
        true
    }

    /// Whether a node `depth` levels down may be read.
    fn depth(&mut self, depth: usize) -> bool {
        let ok = self.bounds.max_depth.is_none_or(|max| depth <= max);
        self.cut.depth |= !ok;
        ok
    }

    /// Marks a node that is named by reference. `false`: it was read already.
    fn first_visit(&mut self, value: &Raw<'p>, seen: &mut HashSet<ObjectIdentifier>) -> bool {
        match value.as_obj_ref() {
            Some(r) if !seen.insert(r.into()) => {
                self.cut.loops = true;
                false
            }
            _ => true,
        }
    }

    fn charge(&mut self, n: usize) -> bool {
        self.bytes = self.bytes.saturating_add(n as u64);
        let ok = self.bounds.max_bytes.is_none_or(|max| self.bytes <= max);
        self.cut.bytes |= !ok;
        ok
    }

    /// Runs `read`, which follows references by itself, and charges what it
    /// read.
    fn counted<T>(&mut self, read: impl FnOnce(&oc::Reading) -> T) -> T {
        let left = self
            .bounds
            .max_bytes
            .map_or(u64::MAX, |max| max.saturating_sub(self.bytes));
        let reading = oc::Reading::new(left);
        let out = read(&reading);
        self.charge(usize::try_from(reading.bytes()).unwrap_or(usize::MAX));
        out
    }

    /// `MaybeRef` is not `Clone`.
    fn copy(&self, value: &Raw<'p>) -> Raw<'p> {
        match value {
            MaybeRef::Ref(r) => MaybeRef::Ref(*r),
            MaybeRef::NotRef(o) => MaybeRef::NotRef(o.clone()),
        }
    }

    fn resolve(&mut self, value: Raw<'p>) -> Option<Object<'p>> {
        let object = match value {
            MaybeRef::Ref(r) => self.xref.get::<Object<'p>>(r.into())?,
            MaybeRef::NotRef(o) => o,
        };
        let size = match &object {
            Object::Dict(d) => d.data().len(),
            Object::Stream(s) => s.dict().data().len(),
            Object::Array(a) => a.data().len(),
            Object::String(s) => s.as_bytes().len(),
            Object::Name(n) => n.as_ref().len(),
            _ => 0,
        };
        self.charge(size).then_some(object)
    }

    fn get(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<Object<'p>> {
        self.resolve(dict.get_raw::<Object<'p>>(key)?)
    }

    fn dict(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<Dict<'p>> {
        self.get(dict, key)?.into_dict_or_stream_dict()
    }

    fn array(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<Array<'p>> {
        self.get(dict, key)?.into_array()
    }

    fn stream(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<Stream<'p>> {
        self.get(dict, key)?.into_stream()
    }

    fn name(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<Name<'p>> {
        self.get(dict, key)?.into_name()
    }

    fn name_string(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<String> {
        Some(lossy(&self.name(dict, key)?))
    }

    fn integer(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<i64> {
        Some(self.get(dict, key)?.into_number()?.as_i64())
    }

    fn bool(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<bool> {
        self.get(dict, key)?.into_bool()
    }

    fn pdf_string(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<PdfString<'p>> {
        self.get(dict, key)?.into_string()
    }

    /// The text string at `key`, decoded.
    fn text(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<String> {
        Some(text::decode(&self.pdf_string(dict, key)?))
    }

    /// [`Self::text`], or the text of a stream there.
    fn text_or_stream(&mut self, object: Object<'p>) -> Option<String> {
        match object {
            Object::String(s) => Some(text::decode(&s)),
            Object::Stream(s) => {
                let data = s.decoded_data().ok()?;
                self.charge(data.len()).then(|| text::decode(&data))
            }
            _ => None,
        }
    }

    /// The members of an array that are counted, each as written.
    fn members(&mut self, array: Option<Array<'p>>) -> Vec<Raw<'p>> {
        let mut out = Vec::new();
        if let Some(array) = array {
            for member in array.raw_iter() {
                if !self.item() {
                    break;
                }
                out.push(member);
            }
        }
        out
    }

    fn numbers(&mut self, dict: &Dict<'p>, key: &[u8]) -> Vec<f64> {
        let array = self.array(dict, key);
        self.members(array)
            .into_iter()
            .filter_map(|v| Some(self.resolve(v)?.into_number()?.as_f64()))
            .collect()
    }

    /// A rectangle as `[left, bottom, right, top]`.
    fn rect(&mut self, dict: &Dict<'p>, key: &[u8]) -> Option<[f64; 4]> {
        let n = self.numbers(dict, key);
        let n: [f64; 4] = n.get(..4)?.try_into().ok()?;
        Some([
            n[0].min(n[2]),
            n[1].min(n[3]),
            n[0].max(n[2]),
            n[1].max(n[3]),
        ])
    }
}

trait ObjectExt<'p> {
    fn into_dict_or_stream_dict(self) -> Option<Dict<'p>>;
}

impl<'p> ObjectExt<'p> for Object<'p> {
    fn into_dict_or_stream_dict(self) -> Option<Dict<'p>> {
        match self {
            Object::Dict(d) => Some(d),
            Object::Stream(s) => Some(s.dict().clone()),
            _ => None,
        }
    }
}

fn lossy(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}
