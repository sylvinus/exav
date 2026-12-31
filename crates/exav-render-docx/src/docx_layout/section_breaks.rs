// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Section geometry across section breaks.
//!
//! ECMA-376 §17.6.22: a section break's `w:type` says how the *next* section
//! starts relative to this one, and an absent `w:type` means `nextPage`.
//! [`handle_section_break`] is the entry point the placement walk uses; it
//! drives the paginator directly:
//!
//! - `nextPage` applies the next section's page size and margins immediately,
//!   then forces a page.
//! - `evenPage` / `oddPage` advance under the preceding section until reaching
//!   the requested parity, then apply the next section's page geometry.
//! - `continuous` keeps the current sheet: left/right margins and gutter apply
//!   at once, top/bottom, header and footer wait for the next page. A page size
//!   change is promoted to a page break, since two sizes cannot share one
//!   sheet. Sizes are compared after rounding.
//! - `nextColumn` advances in the current band and defers geometry until the
//!   next page. A spent band falls through to a new page; page-size or
//!   column-count changes are promoted because they cannot share the sheet.
//!
//! New column geometry is applied at a fresh region and otherwise queued. An
//! omitted column layout resolves to one full-width column.
//!
//! The tracker half ([`SectionLayoutTracker`] and the `apply` / `promote` /
//! `resolve_next_*` functions) is not wired into placement. It is a two-stage
//! scheduling model, and its `nextColumn` arm neither promotes incompatible
//! geometry nor opens the live column region. Its unit tests cover bookkeeping,
//! not the behavior of [`handle_section_break`]; the two must be reconciled
//! before the tracker gains a consumer.
//!
//! Rounding uses ties-toward-`+∞` and NaN-propagating maximum so the values
//! reaching the canonical JSON match the host's numeric semantics.
#![allow(dead_code)]

use crate::docx_layout::LayoutError;
use crate::docx_layout::prescan::{SectionLayoutConfig, default_columns};
use crate::docx_layout::types::{ColumnLayout, PageMargins, SectionBreakBlock, SectionBreakType, Size};

/// Page-flow operations required by section break handling.
pub trait SectionBreakPaginator {
    /// Updates page geometry, rejecting an empty content area.
    fn update_page_layout(
        &mut self,
        page_size: Option<&Size>,
        margins: Option<&PageMargins>,
        apply_immediately: bool,
    ) -> Result<(), LayoutError>;
    fn update_horizontal_margins(&mut self, margins: &PageMargins);
    /// Forces a page break and returns the new page number.
    fn force_page_break(&mut self) -> u32;
    /// Moves to the next column, reporting whether placement now sits at the
    /// start of a fresh column region. Idempotent on a pristine page.
    fn advance_to_next_column(&mut self) -> bool;
    /// Create a new page even when the current page is pristine.
    fn insert_blank_page(&mut self) -> u32;
    /// Marks the current page as an automatic parity filler.
    fn mark_parity_filler(&mut self) {}
    /// Returns the current page size, creating the first page if needed.
    fn current_page_size(&mut self) -> Size;
    fn current_columns(&self) -> ColumnLayout;
    /// Updates the active columns.
    fn update_columns(&mut self, columns: &ColumnLayout);
    /// Queues columns for the next page, leaving the band in force alone.
    fn queue_columns(&mut self, columns: &ColumnLayout);
}

// JS Math.round: nearest integer, ties toward +infinity (Rust's f64::round
// ties away from zero, which differs for negative halves).
fn js_math_round(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    let f = x.floor();
    if x - f >= 0.5 { f + 1.0 } else { f }
}

// Two page sizes cannot share one physical sheet. Sizes are compared after
// rounding, matching the host's numeric semantics.
fn page_size_differs(current: &Size, next: &Size) -> bool {
    js_math_round(next.w) != js_math_round(current.w)
        || js_math_round(next.h) != js_math_round(current.h)
}

pub(crate) fn restart_starts_page<P: SectionBreakPaginator>(
    paginator: &mut P,
    next: &SectionLayoutConfig,
    section_type: Option<SectionBreakType>,
) -> bool {
    match section_type {
        Some(SectionBreakType::Continuous) => {
            page_size_differs(&paginator.current_page_size(), &next.page_size)
        }
        Some(SectionBreakType::NextColumn) => {
            let columns = paginator.current_columns().count;
            columns == 1.0
                || next.columns.as_ref().map_or(1.0, |next| next.count) != columns
                || page_size_differs(&paginator.current_page_size(), &next.page_size)
        }
        _ => true,
    }
}

// One inch at 96 DPI.
const DEFAULT_MARGIN_PX: f64 = 96.0;

/// Missing margins default to one inch; negative top/bottom resolve to absolute distance.
pub fn resolve_page_margins(requested: Option<&PageMargins>) -> PageMargins {
    let top = requested.map_or(DEFAULT_MARGIN_PX, |m| m.top.abs());
    let right = requested.map_or(DEFAULT_MARGIN_PX, |m| m.right);
    let bottom = requested.map_or(DEFAULT_MARGIN_PX, |m| m.bottom.abs());
    let left = requested.map_or(DEFAULT_MARGIN_PX, |m| m.left);
    PageMargins {
        top,
        right,
        bottom,
        left,
        header: Some(requested.and_then(|m| m.header).unwrap_or(top)),
        footer: Some(requested.and_then(|m| m.footer).unwrap_or(bottom)),
    }
}

/// Drives the paginator through a section break, per the module rules.
///
/// Returns whether the new section opened a fresh column region. A same-band
/// `nextColumn` queues its columns and returns false.
///
/// `next_section_config` and `next_section_type` describe the section being
/// entered, not the one ending; the block itself carries no geometry the
/// paginator needs at this point.
pub fn handle_section_break<P: SectionBreakPaginator>(
    _block: &SectionBreakBlock,
    paginator: &mut P,
    next_section_config: &SectionLayoutConfig,
    next_section_type: Option<SectionBreakType>,
    parity_restart: Option<u64>,
) -> Result<bool, LayoutError> {
    // ECMA-376 §17.6.22: w:type specifies how the NEXT section starts relative
    // to this one. Default is 'nextPage' when w:type is absent.
    let break_type = next_section_type.unwrap_or(SectionBreakType::NextPage);
    let page_size = Some(&next_section_config.page_size);
    let margins = Some(&next_section_config.margins);
    let default_cols = default_columns();
    let next_columns = next_section_config
        .columns
        .as_ref()
        .unwrap_or(&default_cols);
    let mut opened_column_region = true;

    match break_type {
        SectionBreakType::NextPage => {
            paginator.update_page_layout(page_size, margins, true)?;
            paginator.force_page_break();
        }

        SectionBreakType::EvenPage => {
            let page_number = paginator.force_page_break();
            if parity_restart.unwrap_or(u64::from(page_number)) % 2 != 0 {
                paginator.mark_parity_filler();
                paginator.insert_blank_page();
            }
            paginator.update_page_layout(page_size, margins, true)?;
        }

        SectionBreakType::OddPage => {
            let page_number = paginator.force_page_break();
            if parity_restart.unwrap_or(u64::from(page_number)) % 2 == 0 {
                paginator.mark_parity_filler();
                paginator.insert_blank_page();
            }
            paginator.update_page_layout(page_size, margins, true)?;
        }

        SectionBreakType::Continuous => {
            let current_size = paginator.current_page_size();
            if page_size_differs(&current_size, &next_section_config.page_size) {
                paginator.update_page_layout(page_size, margins, true)?;
                paginator.force_page_break();
            } else {
                paginator
                    .update_page_layout(page_size, margins, /* apply_immediately */ false)?;
                paginator.update_horizontal_margins(&next_section_config.margins);
            }
        }

        SectionBreakType::NextColumn => {
            // Page size and column count cannot change mid-sheet, so Word
            // promotes incompatible breaks. Otherwise geometry is deferred as
            // the current band advances, falling through when it is spent.
            let current_size = paginator.current_page_size();
            let incompatible = page_size_differs(&current_size, &next_section_config.page_size)
                || next_columns.count != paginator.current_columns().count;
            if incompatible {
                paginator.update_page_layout(page_size, margins, true)?;
                paginator.force_page_break();
            } else {
                paginator
                    .update_page_layout(page_size, margins, /* apply_immediately */ false)?;
                opened_column_region = paginator.advance_to_next_column();
            }
        }
    }

    if opened_column_region {
        paginator.update_columns(next_columns);
    } else {
        paginator.queue_columns(next_columns);
    }
    Ok(opened_column_region)
}

