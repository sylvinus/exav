// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Effective run formatting read from source XML, independent of the editing session.

use std::collections::HashMap;

use crate::docx_parse::{TextFormatting, Theme, XmlElement, merge_text_formatting, parse_run_properties};

/// Run formatting as runs of equal formatting: `(units, readings)`, where the readings are
/// [`RunStyles::effective`]'s.
pub(crate) type Formats = Vec<(u32, [TextFormatting; 2])>;

