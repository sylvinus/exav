//! The files inside a document: those of its list (`/Names /EmbeddedFiles`,
//! ISO 32000-2 7.11.4) and those of its pages' attachment annotations.

use std::collections::HashSet;

use exav_render::pdf_model::{Attachment, Bounds, ObjectIdentifier};
use exav_unpack::hayro::syntax::object::{Dict, Stream};

use super::{Kind, Open, cut, list, object, optional, string};

/// The list, and every page's annotations.
pub(super) const EVERY_PAGE: f64 = -2.0;
/// The list alone.
pub(super) const DOCUMENT: f64 = -1.0;

struct Found {
    files: Vec<Attachment>,
    seen: HashSet<ObjectIdentifier>,
    max: usize,
    cut: bool,
}

impl Found {
    /// A file without a stream (a name of one kept elsewhere) is not listed.
    fn add(&mut self, file: Attachment) {
        let Some(stream) = file.stream else { return };
        if !self.seen.insert(stream) {
            return;
        }
        if self.files.len() == self.max {
            self.cut = true;
        } else {
            self.files.push(file);
        }
    }
}

impl Open {
    /// `{"files":[{"id":..,"name":..,"size":..,"description":..}],"cut":true}`,
    /// at most `max` of them (0: all). `page`: from 0, its annotations; or
    /// [`DOCUMENT`], or [`EVERY_PAGE`].
    pub(super) fn attachments(&self, page: f64, max: f64) -> Result<std::string::String, Kind> {
        let mut found = Found {
            files: Vec::new(),
            seen: HashSet::new(),
            max: if max >= 1.0 { max as usize } else { usize::MAX },
            cut: false,
        };
        if page == DOCUMENT || page == EVERY_PAGE {
            let read = self.model.attachments(&Bounds::default());
            found.cut |= read.cut.any();
            for file in read.value {
                found.add(file);
            }
        }
        let pages = if page == EVERY_PAGE {
            0..self.model.page_count()
        } else if page == DOCUMENT {
            0..0
        } else {
            let page = self.page(page)? as usize;
            page..page + 1
        };
        for page in pages {
            let read = self.model.notes(page, &Bounds::default());
            found.cut |= read.cut.any();
            for file in read.value.into_iter().filter_map(|n| n.attachment) {
                found.add(file);
            }
            // One more than `max` was met: nothing further would be listed.
            if found.cut && found.files.len() == found.max {
                break;
            }
        }
        let mut out = std::string::String::from("{\"files\":");
        list(&mut out, found.files, |out, file| {
            out.push_str("{\"id\":");
            string(out, &file.stream.map(object).unwrap_or_default());
            out.push_str(",\"name\":");
            string(out, &file.name);
            optional(out, "description", file.description.as_deref());
            if let Some(size) = file.size {
                out.push_str(&format!(",\"size\":{size}"));
            }
            out.push('}');
        });
        cut(&mut out, found.cut);
        Ok(out)
    }

    /// The bytes of the file whose stream is `id` (`number.generation`), at
    /// most `max_bytes` of them (0: the bound a stream is decoded under).
    pub(super) fn attachment(&self, id: &str, max_bytes: f64) -> Result<Vec<u8>, Kind> {
        let (number, generation) = id.split_once('.').ok_or(Kind::Argument)?;
        let id = ObjectIdentifier::new(
            number.parse().map_err(|_| Kind::Argument)?,
            generation.parse().map_err(|_| Kind::Argument)?,
        );
        let stream = self.pdf.xref().get::<Stream<'_>>(id).ok_or(Kind::Damaged)?;
        let max = if max_bytes >= 1.0 {
            max_bytes
        } else {
            f64::INFINITY
        };
        let declared = stream
            .dict()
            .get::<Dict<'_>>(b"Params")
            .and_then(|p| p.get::<f64>(b"Size"));
        if declared.is_some_and(|size| size > max) {
            return Err(Kind::Limit);
        }
        let data = stream.decoded_data().map_err(|_| Kind::Damaged)?;
        if data.len() as f64 > max {
            return Err(Kind::Limit);
        }
        Ok(data.into_owned())
    }
}
