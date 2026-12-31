// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The text a laid-out page shows, read from its fragments without building the page.

use std::borrow::Cow;

use serde::Serialize;

use crate::docx_layout::display_list::{
    resident_block_id_key, resident_fragment_block_key, source_blocks_by_key,
};
use crate::docx_layout::types::{
    BlockExtent, Fragment, Input, Layout, LayoutBlock, Page, ParagraphBlock, Run, TableBlock,
    TableFragment, TypesetRow,
};

