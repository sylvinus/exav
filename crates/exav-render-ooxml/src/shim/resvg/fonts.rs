//! `fontdb`'s database as far as it is used: the caller's fonts, asked for by
//! family, weight and slope. Nothing is read from the system.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use skrifa::attribute::Style;
use skrifa::raw::FileRef;
use skrifa::string::StringId;
use skrifa::{FontRef, MetadataProvider};

use super::rustybuzz;

pub(super) struct Face {
    data: Arc<Vec<u8>>,
    index: u32,
    families: Vec<String>,
    weight: f32,
    italic: bool,
    /// The width class as a part of normal, 1.0 being normal.
    stretch: f32,
    /// The face made ready to shape, which copies the font, once.
    shaper: OnceLock<Option<rustybuzz::Face<'static>>>,
}

impl Face {
    pub(super) fn shaper(&self) -> Option<&rustybuzz::Face<'static>> {
        self.shaper
            .get_or_init(|| rustybuzz::Face::from_slice(&self.data, self.index))
            .as_ref()
    }

    /// `None` only if the bytes stopped being a font, which they cannot.
    pub(super) fn font(&self) -> Option<FontRef<'_>> {
        FontRef::from_index(&self.data, self.index).ok()
    }
}

/// How a face is asked for.
#[derive(Clone, Copy)]
pub(super) struct Wanted {
    pub(super) weight: f32,
    pub(super) italic: bool,
}

#[derive(Default)]
pub struct Database {
    faces: Vec<Face>,
    /// Which face has a character, asked once: each asking opens every face.
    having: Mutex<HashMap<char, Option<usize>>>,
}

impl Database {
    pub fn new() -> Self {
        Database::default()
    }

    /// Adds every face of a font or collection. Bytes that are neither add
    /// nothing.
    pub fn load_font_data(&mut self, data: Vec<u8>) {
        let count = match FileRef::new(&data) {
            Ok(FileRef::Font(_)) => 1,
            Ok(FileRef::Collection(c)) => c.len(),
            Err(_) => return,
        };
        // A character no face had may be in this one.
        self.having
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let data = Arc::new(data);
        for index in 0..count {
            let Ok(font) = FontRef::from_index(&data, index) else {
                continue;
            };
            // The typographic family when the font names one, as `fontdb`
            // does, else the plain one.
            let names = |id| {
                font.localized_strings(id)
                    .map(|s| s.chars().collect::<String>())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            };
            let mut families = names(StringId::TYPOGRAPHIC_FAMILY_NAME);
            if families.is_empty() {
                families = names(StringId::FAMILY_NAME);
            }
            if families.is_empty() {
                continue;
            }
            let attributes = font.attributes();
            self.faces.push(Face {
                data: Arc::clone(&data),
                index,
                families,
                weight: attributes.weight.value(),
                italic: attributes.style != Style::Normal,
                stretch: attributes.stretch.ratio(),
                shaper: OnceLock::new(),
            });
        }
    }

    pub(super) fn face(&self, id: usize) -> &Face {
        &self.faces[id]
    }

    /// The face of `family` closest to `wanted`, by the rules of CSS: width
    /// first, then slope, then weight.
    pub(super) fn query(&self, family: &str, wanted: Wanted) -> Option<usize> {
        let of_family = |f: &Face| f.families.iter().any(|n| n == family);
        let score = |f: &Face| {
            let width = (f.stretch - 1.0).abs();
            let slope = u8::from(f.italic != wanted.italic);
            let (w, f) = (wanted.weight, f.weight);
            // Lower is better. Around the middle weights the heavier one up to
            // 500 comes first; light asks go lighter first, bold ones heavier.
            let weight = if f == w {
                (0, 0.0)
            } else if (400.0..=500.0).contains(&w) {
                if f > w && f <= 500.0 {
                    (1, f - w)
                } else if f < w {
                    (2, w - f)
                } else {
                    (3, f - w)
                }
            } else if w < 400.0 {
                if f < w { (1, w - f) } else { (2, f - w) }
            } else if f > w {
                (1, f - w)
            } else {
                (2, w - f)
            };
            (width, slope, weight)
        };
        self.faces
            .iter()
            .enumerate()
            .filter(|(_, f)| of_family(f))
            .min_by(|(_, a), (_, b)| {
                score(a)
                    .partial_cmp(&score(b))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(i, _)| i)
    }

    /// The first face that has a glyph for `c`.
    pub(super) fn with_char(&self, c: char) -> Option<usize> {
        let mut having = self.having.lock().unwrap_or_else(|e| e.into_inner());
        *having.entry(c).or_insert_with(|| {
            self.faces
                .iter()
                .position(|f| f.font().is_some_and(|font| font.charmap().map(c).is_some()))
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.faces.is_empty()
    }
}
