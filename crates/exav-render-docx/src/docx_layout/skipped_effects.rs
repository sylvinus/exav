// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The effects a PNG engine leaves off a page, read from its display list.

use serde_json::Value;

use crate::docx_layout::display_list::{
    DisplayPage, DocAttrs, ImagePrimitive, Primitive, ShapePrimitive, TextRunPrimitive,
};

/// The list of a page a primitive sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    /// `primitives`, watermark included.
    Body,
    Header,
    Footer,
    /// The separator primitives of the note area at this index.
    NoteSeparator(usize),
    /// The primitives of the note area at this index.
    Note(usize),
}

/// A primitive's position on its page: its list and its order in that list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimitiveAt {
    pub region: Region,
    pub index: usize,
}

