// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Pre-placement break policy.

use crate::docx_layout::keep_together::paragraph_breaks_before_run;
use crate::docx_layout::types::LayoutBlock;

/// Why a paragraph opens a fresh page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthoredBreak {
    /// `w:pageBreakBefore` (ECMA-376 §17.3.1.23) on the paragraph itself.
    PageBreakBefore,
    /// A `w:br w:type="page"` run opening the paragraph (§17.3.3.1).
    HardBreakRun,
}

impl AuthoredBreak {
    /// Word keeps space-before across an authored break, not an automatic one.
    /// The variants differ only under `w:suppressSpBfAfterPgBrk` (§17.15.1.87).
    pub fn keeps_leading_spacing(self) -> bool {
        matches!(self, Self::HardBreakRun | Self::PageBreakBefore)
    }
}

/// Why a block forces a fresh page before it is placed, if it does.
pub fn breaks_before_block(block: &LayoutBlock) -> Option<AuthoredBreak> {
    let (property, run) = paragraph_breaks_before_run(block);
    if run {
        Some(AuthoredBreak::HardBreakRun)
    } else if property {
        Some(AuthoredBreak::PageBreakBefore)
    } else {
        None
    }
}

/// Geometry a keep-with-next group is weighed against at the page cursor.
/// `group_height` is the space the whole group (plus its follower's first
/// line) needs; `available_height` is what remains in the current column; and
/// `page_content_height` is the content height of a blank page/column.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeepWithNextFit {
    pub group_height: f64,
    pub available_height: f64,
    pub page_content_height: f64,
    pub page_has_content: bool,
}

/// [`keep_with_next_group_must_advance`] for a group that needs
/// `fresh_page_height` at the top of a blank page, which can be less than at
/// the cursor: spacing owed there does not follow it.
pub fn keep_with_next_group_must_advance_from(
    fit: KeepWithNextFit,
    fresh_page_height: f64,
) -> bool {
    let intact_placement_exists = fresh_page_height <= fit.page_content_height;
    if !intact_placement_exists {
        return false;
    }

    let finishes_at_cursor = fit.group_height <= fit.available_height;
    if finishes_at_cursor {
        return false;
    }

    fit.page_has_content
}

