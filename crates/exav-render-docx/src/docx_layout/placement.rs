// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Where laid-out content lands. Every physical page is read as its regions — the body flow
//! (split per source section), the header and footer bands the page shows, and the notes its
//! note areas hold — and each region lists the paragraph line windows, table row windows and
//! atomic blocks placed there. What a table fragment shows inside its cells comes from the
//! display list's own paint plan, and band selection from its band resolver, so a placement
//! never disagrees with the page it describes.

use std::collections::HashMap;
use std::ops::Range;

use crate::docx_layout::display_list::{TableBlockIn, TableExtentIn, TableFragmentIn};
use crate::docx_layout::footnotes::{NoteContent, NoteKind, note_reference_map_id};
use crate::docx_layout::header_footer::{HeaderFooterKind, HeaderFooterPayload, HeaderFooterType};
use crate::docx_layout::hf_bands::{BandPage, BandSettings, select_band_variant};
use crate::docx_layout::types::{BlockExtent, Fragment, HeaderFooterRefs, Layout, LayoutBlock, MeasuredBlock, NoteWindow, Page, ParagraphBlock, ParagraphExtent, Run, TableBlock, TableExtent, TableFragment, note_window_lines};

