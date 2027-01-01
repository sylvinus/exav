// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! One comment reference per paragraph that ends a comment's range, in what a save writes.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::inline::{InlineNode, Run, RunContent};
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};

