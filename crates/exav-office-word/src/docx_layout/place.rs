// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! The placement walk: measured blocks in, pages of positioned fragments out.
//!
//! One pass over the measured list, a per-kind placer for each block, the
//! paginator holding page and column state, and every look-ahead answered from
//! the prescan plan rather than by re-scanning. Contextual spacing
//! (`w:contextualSpacing`, ECMA-376 §17.3.1.9) is folded into adjacent
//! same-style paragraphs before the walk starts, recursing through table cells.
//!
//! Each block is processed in a fixed order: record a checkpoint if placement
//! stands at a pristine page start; force a page when the block carries
//! `w:pageBreakBefore` or opens with a hard `w:br w:type="page"` run, either
//! carrying the paragraph's space-before onto the new page; at the head of a
//! keep-with-next group, force a page when the group would otherwise straddle
//! the boundary; then dispatch to the placer.
//! A section break reads the *next* section's configuration and break type,
//! falling back to the current break's when the plan has no successor. Column
//! balancing runs over the range up to the next section break, both at the start
//! of the document and after each break that opens multi-column geometry, except
//! when that range ends with `nextColumn` and its successor needs the full band.
//!
//! Unknown block and run kinds raise `Unsupported` rather than being silently
//! dropped, and a measure whose kind disagrees with its block raises `Invalid`.
//!
//! Anchored images and floating text boxes overlay the page and never move the
//! pen; inline images, shapes, charts and inline text boxes consume their
//! measured bbox in flow. Paragraph placement is described on
//! `layout_paragraph`.
//!
//! Checkpoints are resume bookmarks at pristine page starts. They stay resident
//! and never appear in a serialized `Layout`. [`layout_document_incremental`]
//! restarts from the last checkpoint before the edit and stops as soon as
//! page-start geometry and the measured suffix converge with the retained
//! layout, so an edit late in a document does not re-place everything above it.

use crate::docx_layout::LayoutError;
use crate::docx_layout::hooks;
use crate::docx_layout::keep_together::{
    KeepRun, paragraph_can_split, paragraph_is_unbreakable, paragraph_min_leading_slice,
    paragraph_min_trailing_slice, paragraph_widow_control,
};
use crate::docx_layout::line_fit::{slice_fit_height, trailing_leading};
use crate::docx_layout::page_flow::{PageFlowGeometry, Paginator};
use crate::docx_layout::paragraph_spacing::{
    apply_contextual_spacing_measured, get_spacing_after, get_spacing_before,
};
use crate::docx_layout::prescan::{LayoutPlan, SectionLayoutConfig, default_columns, prescan};
use crate::docx_layout::resolve_lines::{ResolvedLine, ResolvedSegment, resolve_line_segments_in, utf16_len};
use crate::docx_layout::section_breaks::resolve_page_margins;
use crate::docx_layout::types::{
    BlockExtent, BlockId, ChartBlock, ChartExtent, ChartFragment, Fragment, ImageBlock,
    ImageExtent, ImageFragment, ImageRunPosition, Input, Layout, LayoutBlock, MeasuredBlock,
    ParagraphBlock, ParagraphExtent, ParagraphFragment, ReservedBlock, ReservedFragment, Run,
    SectionBreakType, ShapeBlock, ShapeExtent, ShapeFragment, Size, TextBoxBlock, TextBoxExtent,
    TextBoxFragment,
};
use crate::docx_layout::utf16_index::RunTexts;

/// Default page size (US Letter in pixels at 96 DPI).
const DEFAULT_PAGE_SIZE: Size = Size {
    w: 816.0,
    h: 1056.0,
};

/// A restart point at the beginning of a pristine page. These bookmarks stay
/// resident in Rust and are deliberately absent from serialized `Layout`.
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutCheckpoint {
    pub block_index: usize,
    pub section_index: usize,
    pub page_index: usize,
    pub page_number: u32,
    pub flow: PageFlowGeometry,
}

/// Resident result of one placement pass, including execution metadata used
/// by the editor engine to propagate dirty-page damage.
#[derive(Debug)]
pub struct CheckpointedLayout {
    pub layout: Layout,
    pub checkpoints: Vec<LayoutCheckpoint>,
    pub placed_blocks: usize,
    pub rebuilt_page_start: usize,
    pub rebuilt_page_end: usize,
}

/// [`CheckpointedLayout`] of an incremental pass with the page ranges it placed afresh.
#[derive(Debug)]
pub struct IncrementalLayout {
    pub checkpointed: CheckpointedLayout,
    /// Ascending within `rebuilt_page_start..rebuilt_page_end`; the pages between
    /// them are retained.
    pub rebuilt_page_ranges: Vec<std::ops::Range<usize>>,
}

struct ConvergenceInput<'a, F: PartialEq> {
    previous_checkpoints: &'a [LayoutCheckpoint],
    previous_fingerprints: &'a [F],
    next_fingerprints: &'a [F],
    dirty_index: usize,
    /// Every dirty block, ascending, when the block count is unchanged.
    dirty: Option<&'a [usize]>,
    /// Whether placement may skip the clean pages between dirty blocks.
    skippable: bool,
    keep_with_next: &'a crate::docx_layout::keep_together::KeepWithNextScan,
    measured: &'a [MeasuredBlock],
    previous_pages: &'a [crate::docx_layout::types::Page],
    /// The last dirty block looked up, with the latest resumable checkpoint
    /// ahead of its restart.
    resume_before: std::cell::Cell<Option<(usize, Option<usize>)>>,
}

/// Where a placement walk met the retained layout.
enum Convergence {
    /// Every later block and page start matches: the retained suffix follows.
    Suffix {
        next: LayoutCheckpoint,
        previous: LayoutCheckpoint,
    },
    /// The retained pages up to `resume` follow unchanged, and placement
    /// resumes there ahead of the next dirty block.
    Skip {
        previous: LayoutCheckpoint,
        resume: LayoutCheckpoint,
        dirty_index: usize,
    },
}

fn pristine_paragraph_start(
    block_index: usize,
    measured: &[MeasuredBlock],
    page: &crate::docx_layout::types::Page,
) -> bool {
    let Some(block) = measured.get(block_index) else {
        return false;
    };
    let Some(Fragment::Paragraph(fragment)) = page.fragments.first() else {
        return false;
    };
    page.columns
        .as_ref()
        .is_none_or(|columns| columns.count <= 1.0)
        && page.float_bands.is_empty()
        && Some(&fragment.block_id) == block.block.block_id()
        && fragment.from_line == 0
        && fragment.carried_from_prev != Some(true)
        && (crate::docx_layout::break_policy::breaks_before_block(&block.block).is_some()
            || block_index
                .checked_sub(1)
                .and_then(|before| measured.get(before))
                .is_some_and(|before| {
                    matches!(
                        before.block,
                        LayoutBlock::PageBreak(_) | LayoutBlock::ColumnBreak(_)
                    )
                }))
}

/// Paragraph-relative shapes placed ahead of the paragraph that anchors them.
struct HoistedRun {
    page_index: usize,
    shapes: Vec<(usize, usize)>,
}

fn is_paragraph_relative(shape: &ShapeBlock) -> bool {
    shape
        .position
        .as_ref()
        .and_then(|position| position.vertical.as_ref())
        .and_then(|vertical| vertical.relative_to.as_deref())
        == Some("paragraph")
}

fn follows_authored_break(preceding: &[MeasuredBlock]) -> bool {
    preceding
        .iter()
        .rev()
        .find(|measured| {
            !matches!(&measured.block, LayoutBlock::Shape(shape) if shape.position.is_some())
        })
        .is_some_and(|measured| {
            matches!(
                measured.block,
                LayoutBlock::PageBreak(_)
                    | LayoutBlock::ColumnBreak(_)
                    | LayoutBlock::SectionBreak(_)
            )
        })
}

/// Whether a paragraph leaves the page only because its first line has no room.
fn first_line_overflows(measured: &MeasuredBlock, paginator: &mut Paginator) -> bool {
    let (LayoutBlock::Paragraph(block), BlockExtent::Paragraph(measure)) =
        (&measured.block, &measured.measure)
    else {
        return false;
    };
    if measure.lines.is_empty()
        || crate::docx_layout::break_policy::breaks_before_block(&measured.block).is_some()
        || measure
            .lines
            .iter()
            .any(|line| line.float_skip_before.is_some_and(|skip| skip > 0.0))
    {
        return false;
    }
    let state_idx = paginator.get_current();
    let leading = paginator
        .leading_spacing(get_spacing_before(block))
        .max(paginator.state(state_idx).deferred_spacing);
    let first_line = &measure.lines[0];
    !paginator.fits_on_current_page(
        first_line.line_height + leading,
        trailing_leading(block, first_line),
    )
}

/// Moves a hoisted run onto the page its paragraph landed on, ahead of the
/// paragraph. A paragraph placed in several fragments keeps its run behind.
fn relocate_hoisted_run(
    run: &HoistedRun,
    measured: &[MeasuredBlock],
    paginator: &mut Paginator,
    paragraph_start: (usize, usize),
    placed_fragments: usize,
) {
    let (page_index, paragraph_index) = paragraph_start;
    let state_idx = paginator.get_current();
    if page_index <= run.page_index
        || placed_fragments != 1
        || paginator.state(state_idx).page_index != page_index
        || paginator.pages[run.page_index].fragments.len() <= run.shapes.len()
    {
        return;
    }
    let Some(Fragment::Paragraph(paragraph)) =
        paginator.pages[page_index].fragments.get(paragraph_index)
    else {
        return;
    };
    let flow_y = paragraph.y;
    for &(block_index, fragment_index) in run.shapes.iter().rev() {
        let fragment = paginator.pages[run.page_index]
            .fragments
            .remove(fragment_index);
        paginator.pages[page_index]
            .fragments
            .insert(paragraph_index, fragment);
        let (LayoutBlock::Shape(block), BlockExtent::Shape(measure)) =
            (&measured[block_index].block, &measured[block_index].measure)
        else {
            continue;
        };
        let (x, y) = resolve_object_position_at(
            block.position.as_ref(),
            measure.width,
            measure.height,
            paginator,
            flow_y,
        );
        let column_x = paginator.get_column_x(paginator.state(state_idx).column_index);
        if let Fragment::Shape(shape) = &mut paginator.pages[page_index].fragments[paragraph_index]
        {
            shape.x = x;
            shape.y = y;
            shape.wrap_offset_x = Some(x - column_x);
        }
    }
}

fn is_floating_drawing(block: &LayoutBlock) -> bool {
    match block {
        LayoutBlock::Shape(shape) => shape.position.is_some(),
        LayoutBlock::TextBox(text_box) => is_floating_text_box_block(text_box),
        LayoutBlock::Table(table) => table.floating.is_some(),
        LayoutBlock::Image(image) => is_anchored_image(image),
        _ => false,
    }
}

fn is_anchored_image(image: &ImageBlock) -> bool {
    image
        .anchor
        .as_ref()
        .and_then(|anchor| anchor.is_anchored)
        .unwrap_or(false)
}

fn has_lead_float_skip(measured: &MeasuredBlock) -> bool {
    matches!(&measured.measure, BlockExtent::Paragraph(extent)
        if extent.lines.first().and_then(|line| line.float_skip_before)
            .is_some_and(|skip| skip > 0.0))
}

impl<F: PartialEq> ConvergenceInput<'_, F> {
    fn retained_match(
        &self,
        checkpoint: &LayoutCheckpoint,
        opening_fragment_geometry: Option<&crate::docx_layout::page_flow::OpeningFragmentGeometry>,
    ) -> Option<Convergence> {
        // A lead skip's drop depends on the floats right before its paragraph,
        // which a retained suffix would not re-check.
        if checkpoint.block_index <= self.dirty_index
            || self
                .measured
                .get(checkpoint.block_index..)
                .and_then(|rest| rest.iter().find(|block| !is_floating_drawing(&block.block)))
                .is_some_and(has_lead_float_skip)
        {
            return None;
        }
        let suffix_matches = match self.dirty {
            Some(dirty) => dirty
                .last()
                .is_none_or(|&last| last < checkpoint.block_index),
            None => {
                self.previous_fingerprints.get(checkpoint.block_index..)
                    == self.next_fingerprints.get(checkpoint.block_index..)
            }
        };
        if !suffix_matches && !self.skippable {
            return None;
        }
        // Checkpoints are in placement order, so those of one block are adjacent.
        let first = self
            .previous_checkpoints
            .partition_point(|previous| previous.block_index < checkpoint.block_index);
        let previous = self.previous_checkpoints[first..]
            .iter()
            .take_while(|previous| previous.block_index == checkpoint.block_index)
            .find(|previous| {
                previous.section_index == checkpoint.section_index
                    && previous.page_number == checkpoint.page_number
                    && self
                        .previous_pages
                        .get(previous.page_index)
                        .is_some_and(|page| {
                            page.opening_fragment_geometry.as_deref() == opening_fragment_geometry
                        })
                    && if suffix_matches {
                        flow_matches_from_page(
                            &previous.flow,
                            &checkpoint.flow,
                            checkpoint.page_number,
                        )
                    } else {
                        previous.flow == checkpoint.flow
                    }
            })?;
        if suffix_matches {
            return Some(Convergence::Suffix {
                next: checkpoint.clone(),
                previous: previous.clone(),
            });
        }
        if previous.page_index != checkpoint.page_index {
            return None;
        }
        let dirty = self.dirty?;
        let next_dirty =
            *dirty.get(dirty.partition_point(|&index| index < checkpoint.block_index))?;
        let resume_index = match self.resume_before.get() {
            Some((dirty_index, resume)) if dirty_index == next_dirty => resume,
            _ => {
                let restart = restart_index(self.keep_with_next, next_dirty);
                let end = self
                    .previous_checkpoints
                    .partition_point(|resume| resume.block_index < restart);
                let resume = self.previous_checkpoints[..end]
                    .iter()
                    .rposition(|resume| resumable(resume, self.measured, self.previous_pages));
                self.resume_before.set(Some((next_dirty, resume)));
                resume
            }
        };
        let resume = &self.previous_checkpoints[resume_index?];
        if resume.page_index <= previous.page_index {
            return None;
        }
        Some(Convergence::Skip {
            previous: previous.clone(),
            resume: resume.clone(),
            dirty_index: next_dirty,
        })
    }
}

fn flow_matches_from_page(
    previous: &PageFlowGeometry,
    next: &PageFlowGeometry,
    page_number: u32,
) -> bool {
    if previous == next {
        return true;
    }
    let mut flow = previous.clone();
    flow.footnote_reserved_heights
        .clone_from(&next.footnote_reserved_heights);
    if flow != *next {
        return false;
    }
    let previous = previous.footnote_reserved_heights.as_deref();
    let next = next.footnote_reserved_heights.as_deref();
    let reservation = |heights: Option<&std::collections::BTreeMap<String, f64>>, page: u32| {
        heights
            .and_then(|heights| heights.get(&page.to_string()).copied())
            .unwrap_or(0.0)
    };
    previous
        .into_iter()
        .flat_map(|heights| heights.keys())
        .chain(next.into_iter().flat_map(|heights| heights.keys()))
        .filter_map(|key| key.parse::<u32>().ok())
        .filter(|&page| page > 0 && page >= page_number)
        .all(|page| reservation(previous, page) == reservation(next, page))
}

/// Whether placement restarted at `checkpoint` lays out what follows as the walk
/// that recorded it did. A queued section geometry belongs to the page after the
/// checkpoint's; a block that opened a page whose geometry differs from the page
/// before was fitted under the earlier geometry; a table's rows were fitted
/// against the room left on the page before; and a floating or anchored object
/// that opened its page would be placed again from its anchor's offset, as
/// would a paragraph whose first-line clearance depends on earlier floats.
/// The first page restarts from the document's origin instead.
fn resumable(
    checkpoint: &LayoutCheckpoint,
    measured: &[MeasuredBlock],
    pages: &[crate::docx_layout::types::Page],
) -> bool {
    let Some(MeasuredBlock {
        block: LayoutBlock::Paragraph(block),
        ..
    }) = measured.get(checkpoint.block_index)
    else {
        return false;
    };
    if has_lead_float_skip(&measured[checkpoint.block_index]) {
        return false;
    }
    let Some(page) = pages.get(checkpoint.page_index) else {
        return false;
    };
    let mut fragments = page.fragments.iter().filter_map(|fragment| match fragment {
        Fragment::Paragraph(fragment) if fragment.block_id == block.id => Some(fragment),
        _ => None,
    });
    let starts_paragraph = fragments.next().is_some_and(|fragment| {
        fragment.from_line == 0 && fragment.carried_from_prev != Some(true)
    }) && (fragments.next().is_none()
        || pristine_paragraph_start(checkpoint.block_index, measured, page));
    let flow = &checkpoint.flow;
    checkpoint.page_index > 0
        && page.opening_fragment_geometry.is_none()
        && starts_paragraph
        && flow.pending_page_size.is_none()
        && flow.pending_margins.is_none()
        && flow.pending_columns.is_none()
}

/// Checkpoints in placement order: by block, then by page for a block that
/// opens two.
fn checkpoint_order(checkpoint: &LayoutCheckpoint) -> (usize, usize) {
    (checkpoint.block_index, checkpoint.page_index)
}

/// The block placement resumes before for a change at `dirty_index`. A dirty
/// block that opened a page may now start on the one before it (a removed page
/// break, a paragraph that now fits), and one inside or right after a
/// keep-with-next run can move that run's head, so resume strictly before either.
/// Right after a run counts even when the dirty block is no longer its
/// follower: a page break it gained releases the run from it.
fn restart_index(
    keep_with_next: &crate::docx_layout::keep_together::KeepWithNextScan,
    dirty_index: usize,
) -> usize {
    keep_with_next
        .groups_by_head
        .range(..=dirty_index)
        .rev()
        .take(2)
        .filter(|(_, group)| {
            group.members.contains(&dirty_index) || group.tail_index + 1 == dirty_index
        })
        .map(|(&head, _)| head)
        .min()
        .unwrap_or(dirty_index)
}

#[derive(Clone, Copy, PartialEq)]
enum Edge {
    Start,
    End,
}

fn run_boundary_pm_pos(run: Option<&Run>, char_offset: usize, edge: Edge) -> Option<f64> {
    let run = run?;

    if let Run::Text(r) = run {
        if let Some(pm_start) = r.pm_start {
            let clamped = char_offset.min(utf16_len(&r.text));
            return Some(pm_start + clamped as f64);
        }
        return if edge == Edge::End { r.pm_end } else { None };
    }

    if edge == Edge::End {
        if let Some(pm_end) = run.pm_end() {
            return Some(pm_end);
        }
        return run.pm_start().map(|pm| pm + 1.0);
    }
    run.pm_start()
}

/// Document range covered by lines `[from_line, to_line)`.
///
/// The paragraph's own bounds win at its true first and last line, so a
/// single-fragment paragraph keeps the range it declared; interior fragment
/// edges come from the head and tail runs of their boundary lines. Any edge
/// that stays unresolved falls back to the paragraph, and an end that would not
/// exceed its start is nudged forward by one so the range is never empty.
fn get_paragraph_fragment_pm_range(
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
    from_line: usize,
    to_line: usize,
) -> (Option<f64>, Option<f64>) {
    if measure.lines.is_empty() || from_line >= to_line {
        return (block.pm_start, block.pm_end);
    }

    let first_line = measure.lines.get(from_line);
    let last_line = measure.lines.get(to_line - 1);
    let first_run = first_line.and_then(|l| block.runs.get(l.head_run));
    let last_run = last_line.and_then(|l| block.runs.get(l.tail_run));
    let first_char = first_line.map_or(0, |l| l.head_char);
    let last_char = last_line.map_or(0, |l| l.tail_char);

    let mut pm_start = if from_line == 0 {
        block
            .pm_start
            .or_else(|| run_boundary_pm_pos(first_run, first_char, Edge::Start))
    } else {
        run_boundary_pm_pos(first_run, first_char, Edge::Start)
    };
    let mut pm_end = if to_line >= measure.lines.len() {
        block
            .pm_end
            .or_else(|| run_boundary_pm_pos(last_run, last_char, Edge::End))
    } else {
        run_boundary_pm_pos(last_run, last_char, Edge::End)
    };

    if pm_start.is_none() {
        pm_start = block.pm_start;
    }
    if pm_end.is_none() {
        pm_end = block.pm_end;
    }
    if let (Some(s), Some(e)) = (pm_start, pm_end)
        && e <= s
    {
        pm_end = Some(s + 1.0);
    }

    (pm_start, pm_end)
}

fn is_floating_wrap_type(wrap_type: Option<&str>) -> bool {
    matches!(
        wrap_type,
        Some("square") | Some("tight") | Some("through") | Some("behind") | Some("inFront")
    )
}

/// A text box floats when it declares float display, a floating wrap type, or
/// `topAndBottom` wrapping.
fn is_floating_text_box_block(block: &TextBoxBlock) -> bool {
    block.display_mode.as_deref() == Some("float")
        || is_floating_wrap_type(block.wrap_type.as_deref())
        || block.wrap_type.as_deref() == Some("topAndBottom")
}

/// The paginator a pass from the document's first block starts with.
fn origin_paginator(
    initial_config: &SectionLayoutConfig,
    plan: &LayoutPlan,
    options: &crate::docx_layout::types::LayoutOptions,
) -> Result<Paginator, LayoutError> {
    let mut paginator = Paginator::new(
        initial_config.page_size.clone(),
        initial_config.margins.clone(),
        initial_config
            .columns
            .clone()
            .unwrap_or_else(default_columns),
        options.footnote_reserved_heights.clone(),
    )?;
    if let Some(indices) = &plan.region_section_indices {
        paginator.set_region_section_indices(indices.clone());
    }
    paginator.set_section_page_margins(options.section_page_margins.clone().unwrap_or_default());
    paginator.set_physical_section_page_margins(
        options
            .physical_section_page_margins
            .clone()
            .unwrap_or_default(),
    );
    paginator
        .set_section_page_float_bands(options.section_page_float_bands.clone().unwrap_or_default());
    if let Some(Some(restart)) = plan.section_page_restarts.first() {
        paginator.restart_page_numbering(restart.start);
    }
    Ok(paginator)
}

/// Converts measured blocks into positioned pages, discarding checkpoints.
pub fn layout_document(input: &mut Input) -> Result<Layout, LayoutError> {
    Ok(layout_document_checkpointed(input)?.layout)
}

/// Full placement while retaining clean page-start checkpoints in Rust.
pub fn layout_document_checkpointed(input: &mut Input) -> Result<CheckpointedLayout, LayoutError> {
    layout_document_recording_columns(input, None)
}

/// Placement with each flow fragment's containing column width.
pub fn layout_document_with_column_widths(
    input: &mut Input,
) -> Result<(Layout, Vec<(BlockId, f64)>), LayoutError> {
    let mut widths = Vec::new();
    let run = layout_document_recording_columns(input, Some(&mut widths))?;
    Ok((run.layout, widths))
}

fn layout_document_recording_columns(
    input: &mut Input,
    column_widths: Option<&mut Vec<(BlockId, f64)>>,
) -> Result<CheckpointedLayout, LayoutError> {
    input.clamp_column_counts();
    let measured = &mut input.measured;
    let options = &input.options;

    let page_size = options.page_size.clone().unwrap_or(DEFAULT_PAGE_SIZE);
    let margins = resolve_page_margins(options.margins.as_ref());
    let final_page_size = options
        .final_page_size
        .clone()
        .unwrap_or_else(|| page_size.clone());
    let final_margins = options
        .final_margins
        .clone()
        .unwrap_or_else(|| margins.clone());

    let content_width = page_size.w - margins.left - margins.right;
    if content_width <= 0.0 {
        return Err(LayoutError::Invalid(
            "layoutDocument: page size and margins yield no content area".into(),
        ));
    }

    let body_config = SectionLayoutConfig {
        page_size: page_size.clone(),
        margins: margins.clone(),
        columns: options.columns.clone(),
    };
    let final_config = SectionLayoutConfig {
        page_size: final_page_size,
        margins: final_margins,
        columns: options.columns.clone(),
    };

    // mutate spacing attrs before anything reads them — the keep-with-next
    // group height must see contextual-spacing suppression (§17.3.1.9)
    apply_contextual_spacing_measured(measured);

    let mut plan = prescan(
        measured,
        &body_config,
        final_config,
        options.body_break_type,
    )?;
    plan.section_page_restarts = options.section_page_restarts.clone().unwrap_or_default();

    let initial_config = plan.section_configs.first().cloned().unwrap_or(body_config);

    let mut paginator = origin_paginator(&initial_config, &plan, options)?;
    paginator.fragment_column_widths = column_widths.as_ref().map(|_| Vec::new());

    let placement = place::<u64>(
        measured,
        &plan,
        &mut paginator,
        &initial_config,
        0,
        0,
        0,
        None,
    )?;

    // an empty document still yields page 1
    if paginator.pages.is_empty() {
        paginator.get_current();
    }

    let page_count = paginator.pages.len();
    if let Some(widths) = column_widths {
        *widths = paginator.fragment_column_widths.take().unwrap_or_default();
    }
    Ok(CheckpointedLayout {
        layout: Layout {
            page_size,
            pages: paginator.pages,
            columns: options.columns.clone(),
            headers: None,
            footers: None,
            page_gap: options.page_gap,
            partial: false,
            cached_page_totals: false,
        },
        checkpoints: placement.checkpoints,
        placed_blocks: placement.placed_blocks,
        rebuilt_page_start: 0,
        rebuilt_page_end: page_count,
    })
}

/// [`layout_document_incremental`], reporting the page ranges it placed afresh.
pub fn layout_document_incremental_ranges<F: PartialEq>(
    input: &mut Input,
    previous_layout: &mut Layout,
    previous_checkpoints: &[LayoutCheckpoint],
    previous_fingerprints: &[F],
    next_fingerprints: &[F],
    dirty_index: usize,
) -> Result<IncrementalLayout, LayoutError> {
    layout_document_incremental_with_display_reuse(
        input,
        previous_layout,
        previous_checkpoints,
        previous_fingerprints,
        next_fingerprints,
        dirty_index,
        false,
    )
}

#[doc(hidden)]
pub fn layout_document_incremental_with_display_reuse<F: PartialEq>(
    input: &mut Input,
    previous_layout: &mut Layout,
    previous_checkpoints: &[LayoutCheckpoint],
    previous_fingerprints: &[F],
    next_fingerprints: &[F],
    dirty_index: usize,
    reuse_display: bool,
) -> Result<IncrementalLayout, LayoutError> {
    input.clamp_column_counts();
    let options = &input.options;
    let page_size = options.page_size.clone().unwrap_or(DEFAULT_PAGE_SIZE);
    let margins = resolve_page_margins(options.margins.as_ref());
    let final_page_size = options
        .final_page_size
        .clone()
        .unwrap_or_else(|| page_size.clone());
    let final_margins = options
        .final_margins
        .clone()
        .unwrap_or_else(|| margins.clone());
    if page_size.w - margins.left - margins.right <= 0.0 {
        return Err(LayoutError::Invalid(
            "layoutDocument: page size and margins yield no content area".into(),
        ));
    }

    let body_config = SectionLayoutConfig {
        page_size: page_size.clone(),
        margins,
        columns: options.columns.clone(),
    };
    let final_config = SectionLayoutConfig {
        page_size: final_page_size,
        margins: final_margins,
        columns: options.columns.clone(),
    };
    apply_contextual_spacing_measured(&mut input.measured);
    let mut plan = prescan(
        &input.measured,
        &body_config,
        final_config,
        options.body_break_type,
    )?;
    plan.section_page_restarts = options.section_page_restarts.clone().unwrap_or_default();
    let initial_config = plan.section_configs.first().cloned().unwrap_or(body_config);
    let restart = restart_index(&plan.keep_with_next, dirty_index);
    let follows_section_mark = |index: usize| {
        let block = |index: usize| input.measured.get(index).map(|measured| &measured.block);
        index.checked_sub(1).is_some_and(|mark| {
            block(mark).is_some_and(|paragraph| {
                crate::docx_layout::measure_blocks::is_section_break_mark(
                    paragraph,
                    mark.checked_sub(1).and_then(block),
                    block(index),
                )
            })
        })
    };
    // The section type decides where the mark ahead of its opening break sits.
    let restart = if follows_section_mark(dirty_index) {
        restart.min(restart_index(&plan.keep_with_next, dirty_index - 1))
    } else {
        restart
    };
    // Balancing weighs all of a section's content, so an edit anywhere in a
    // section whose columns balance resumes before the section opens them.
    let dirty_section = plan
        .break_indices
        .partition_point(|&index| index < dirty_index);
    let restart = if section_balances_columns(&plan, dirty_section, &initial_config) {
        restart.min(section_start(&plan, dirty_section))
    } else {
        restart
    };
    // Without a resumable checkpoint ahead of the change, placement starts
    // afresh at the document's origin, still converging with the retained layout.
    let resume = previous_checkpoints.iter().rev().find(|checkpoint| {
        checkpoint.block_index < restart
            && resumable(checkpoint, &input.measured, &previous_layout.pages)
    });
    let resume_page = resume.map_or(0, |resume| resume.page_index);
    let changed: Option<Vec<usize>> = (previous_fingerprints.len() == next_fingerprints.len())
        .then(|| {
            previous_fingerprints
                .iter()
                .zip(next_fingerprints)
                .enumerate()
                .filter(|(_, (previous, next))| previous != next)
                .map(|(index, _)| index)
                .collect()
        });
    // A block's placement can depend on the block before it (a section mark on
    // the page break ahead of it), so the block after each changed one is dirty
    // too. With a changed block count no retained suffix lines up at all.
    let dirty: Option<Vec<usize>> = changed.as_ref().map(|changed| {
        changed
            .iter()
            .flat_map(|&index| [index, index + 1])
            .filter(|&index| index < next_fingerprints.len())
            .fold(Vec::new(), |mut dirty, index| {
                if dirty.last() != Some(&index) {
                    dirty.push(index);
                }
                dirty
            })
    });
    // Clean stretches between dirty blocks are skipped only where a page start
    // alone decides what follows: one column throughout, no reserved note space,
    // no later section break that changed and none that ends on a section mark.
    let skippable = dirty.as_ref().is_some_and(|dirty| !dirty.is_empty())
        && plan
            .section_configs
            .iter()
            .chain([&initial_config])
            .all(|config| {
                config
                    .columns
                    .as_ref()
                    .is_none_or(|columns| columns.count <= 1.0)
            })
        && options
            .footnote_reserved_heights
            .as_ref()
            .is_none_or(|heights| heights.is_empty())
        && !changed
            .iter()
            .flatten()
            .skip(1)
            .any(|&index| matches!(input.measured[index].block, LayoutBlock::SectionBreak(_)))
        && !changed
            .iter()
            .flatten()
            .any(|&index| follows_section_mark(index));

    // Place each dirty stretch in turn without touching the retained pages, so
    // a failure leaves the caller's layout as it was.
    let mut segments: Vec<(usize, Vec<crate::docx_layout::types::Page>, Option<Convergence>)> = Vec::new();
    let mut checkpoints: Vec<_> = resume.map_or_else(Vec::new, |resume| {
        previous_checkpoints
            .iter()
            .filter(|checkpoint| checkpoint_order(checkpoint) < checkpoint_order(resume))
            .cloned()
            .collect()
    });
    let mut placed_blocks = 0;
    let mut start = resume.cloned();
    let mut segment_dirty = dirty_index;
    loop {
        let (block_index, section_index, page_index, mut paginator) = match &start {
            Some(start) => {
                let mut paginator = Paginator::resume_in_section(
                    &start.flow,
                    start.page_number,
                    start.section_index,
                    options.footnote_reserved_heights.clone(),
                )?;
                if let Some(indices) = &plan.region_section_indices {
                    paginator.set_region_section_indices(indices.clone());
                }
                paginator.set_section_page_margins(
                    options.section_page_margins.clone().unwrap_or_default(),
                );
                paginator.set_physical_section_page_margins(
                    options
                        .physical_section_page_margins
                        .clone()
                        .unwrap_or_default(),
                );
                paginator.set_section_page_float_bands(
                    options.section_page_float_bands.clone().unwrap_or_default(),
                );
                (
                    start.block_index,
                    start.section_index,
                    start.page_index,
                    paginator,
                )
            }
            None => (0, 0, 0, origin_paginator(&initial_config, &plan, options)?),
        };
        if segments.is_empty() && !checkpoints.is_empty() {
            let reservations = paginator.snapshot_geometry().footnote_reserved_heights;
            for checkpoint in &mut checkpoints {
                checkpoint
                    .flow
                    .footnote_reserved_heights
                    .clone_from(&reservations);
            }
        }
        let convergence = ConvergenceInput {
            previous_checkpoints,
            previous_fingerprints,
            next_fingerprints,
            dirty_index: segment_dirty,
            dirty: dirty.as_deref(),
            skippable,
            keep_with_next: &plan.keep_with_next,
            measured: &input.measured,
            previous_pages: &previous_layout.pages,
            resume_before: std::cell::Cell::new(None),
        };
        let placement = place(
            &input.measured,
            &plan,
            &mut paginator,
            &initial_config,
            block_index,
            section_index,
            page_index,
            Some(&convergence),
        )?;
        placed_blocks += placement.placed_blocks;
        checkpoints.extend(placement.checkpoints);
        let next = match &placement.converged {
            Some(Convergence::Skip {
                previous,
                resume,
                dirty_index,
            }) => {
                let bound = |checkpoint: &LayoutCheckpoint| {
                    previous_checkpoints.partition_point(|retained| {
                        checkpoint_order(retained) < checkpoint_order(checkpoint)
                    })
                };
                checkpoints
                    .extend_from_slice(&previous_checkpoints[bound(previous)..bound(resume)]);
                segment_dirty = *dirty_index;
                Some(resume.clone())
            }
            _ => None,
        };
        segments.push((page_index, paginator.pages, placement.converged));
        match next {
            Some(resume) => start = Some(resume),
            None => break,
        }
    }

    // A segment's trailing pages that came out as their retained pages do once
    // their positions move, and hold only clean blocks, are those retained pages
    // and reported as retained: a page start inside a split block offers no
    // checkpoint, so placement only meets the retained layout past it.
    let settled: Vec<Vec<crate::docx_layout::types::Page>> = segments
        .iter()
        .map(
            |(_, placed, converged)| match (dirty.as_deref(), converged) {
                (
                    Some(dirty),
                    Some(Convergence::Skip { previous, .. } | Convergence::Suffix { previous, .. }),
                ) if reuse_display
                    && options
                        .footnote_reserved_heights
                        .as_ref()
                        .is_none_or(|heights| heights.is_empty()) =>
                {
                    settled_trailing_pages(
                        placed,
                        &previous_layout.pages
                            [..previous.page_index.min(previous_layout.pages.len())],
                        &input.measured,
                        dirty,
                    )
                }
                _ => Vec::new(),
            },
        )
        .collect();
    let mut retained = std::mem::take(&mut previous_layout.pages)
        .into_iter()
        .enumerate()
        .peekable();
    let mut take_retained = |from: usize, to: usize, pages: &mut Vec<crate::docx_layout::types::Page>| {
        while let Some((index, _)) = retained.peek() {
            if *index >= to {
                break;
            }
            let (index, page) = retained.next().expect("peeked page");
            if index >= from {
                pages.push(page);
            }
        }
    };
    let mut pages = Vec::new();
    take_retained(0, resume_page, &mut pages);
    let mut rebuilt_page_ranges = Vec::with_capacity(segments.len());
    let mut reused_ranges = Vec::new();
    for ((start_page, mut placed, converged), mut settled) in segments.into_iter().zip(settled) {
        debug_assert_eq!(pages.len(), start_page);
        let rebuilt_start = pages.len();
        placed.truncate(placed.len() - settled.len());
        pages.append(&mut placed);
        rebuilt_page_ranges.push(rebuilt_start..pages.len());
        pages.append(&mut settled);
        let reused_start = pages.len();
        let first_block = match &converged {
            Some(Convergence::Skip { previous, .. } | Convergence::Suffix { previous, .. }) => {
                previous.block_index
            }
            None => 0,
        };
        match converged {
            Some(Convergence::Skip {
                previous, resume, ..
            }) => take_retained(previous.page_index, resume.page_index, &mut pages),
            Some(Convergence::Suffix { next, previous }) => {
                debug_assert_eq!(pages.len(), next.page_index);
                take_retained(previous.page_index, usize::MAX, &mut pages);
                let page_shift = next.page_index as isize - previous.page_index as isize;
                checkpoints.extend(
                    previous_checkpoints
                        .iter()
                        .filter(|checkpoint| {
                            checkpoint_order(checkpoint) >= checkpoint_order(&previous)
                        })
                        .cloned()
                        .map(|mut checkpoint| {
                            checkpoint.page_index =
                                (checkpoint.page_index as isize + page_shift) as usize;
                            checkpoint
                                .flow
                                .footnote_reserved_heights
                                .clone_from(&next.flow.footnote_reserved_heights);
                            checkpoint
                        }),
                );
            }
            None => {}
        }
        reused_ranges.push((reused_start..pages.len(), first_block));
    }
    refresh_reused_page_ranges(&mut pages, &reused_ranges, &input.measured);

    Ok(IncrementalLayout {
        checkpointed: CheckpointedLayout {
            layout: Layout {
                page_size,
                pages,
                columns: options.columns.clone(),
                headers: None,
                footers: None,
                page_gap: options.page_gap,
                partial: false,
                cached_page_totals: false,
            },
            checkpoints,
            placed_blocks,
            rebuilt_page_start: resume_page,
            rebuilt_page_end: rebuilt_page_ranges
                .last()
                .map_or(resume_page, |range| range.end),
        },
        rebuilt_page_ranges,
    })
}

struct PlacementOutcome {
    checkpoints: Vec<LayoutCheckpoint>,
    placed_blocks: usize,
    converged: Option<Convergence>,
}

/// How the section after `section_index` starts: its own type, which ECMA-376 17.6.22
/// defaults to `nextPage` when absent, so it never inherits the preceding section's.
fn break_type_after_section(plan: &LayoutPlan, section_index: usize) -> Option<SectionBreakType> {
    plan.section_break_types
        .get(section_index + 1)
        .copied()
        .flatten()
}

/// `changed` is the answer for the section `from`.
fn continuous_horizontal_frame(
    plan: &LayoutPlan,
    mut changed: bool,
    from: usize,
    section_index: usize,
) -> bool {
    for index in from + 1..=section_index {
        if break_type_after_section(plan, index - 1) != Some(SectionBreakType::Continuous) {
            changed = false;
            continue;
        }
        let previous = &plan.section_configs[index - 1];
        let current = &plan.section_configs[index];
        let previous_columns = previous.columns.clone().unwrap_or_else(default_columns);
        let current_columns = current.columns.clone().unwrap_or_else(default_columns);
        changed |= previous.margins.left != current.margins.left
            || previous.margins.right != current.margins.right
            || previous_columns.count != current_columns.count
            || (0..current_columns.column_count()).any(|column| {
                let rectangle = |columns: &crate::docx_layout::types::ColumnLayout| {
                    crate::docx_layout::page_flow::column_rectangle_at(
                        current.page_size.w,
                        current.margins.left,
                        current.margins.right,
                        columns,
                        column,
                    )
                };
                rectangle(&previous_columns) != rectangle(&current_columns)
            });
    }
    changed
}

fn section_ends_with_next_column(plan: &LayoutPlan, section_index: usize) -> bool {
    plan.break_indices.get(section_index).is_some()
        && break_type_after_section(plan, section_index) == Some(SectionBreakType::NextColumn)
}

/// Whether placement balances a section's columns where its column region opens.
fn section_balances_columns(
    plan: &LayoutPlan,
    section_index: usize,
    initial_config: &SectionLayoutConfig,
) -> bool {
    plan.section_configs
        .get(section_index)
        .unwrap_or(initial_config)
        .columns
        .as_ref()
        .map_or(1.0, |columns| columns.count)
        > 1.0
        && !section_ends_with_next_column(plan, section_index)
}

/// The index of a section's first block.
fn section_start(plan: &LayoutPlan, section_index: usize) -> usize {
    section_index
        .checked_sub(1)
        .and_then(|previous| plan.break_indices.get(previous))
        .map_or(0, |section_break| section_break + 1)
}

/// The block walk itself, per the module's ordering rules. Returns early once
/// a checkpoint matches the retained layout, which is how incremental placement
/// detects convergence.
fn place<F: PartialEq>(
    measured: &[MeasuredBlock],
    plan: &LayoutPlan,
    paginator: &mut Paginator,
    initial_config: &SectionLayoutConfig,
    start_index: usize,
    mut section_idx: usize,
    page_index_offset: usize,
    convergence: Option<&ConvergenceInput<'_, F>>,
) -> Result<PlacementOutcome, LayoutError> {
    let mut checkpoints = Vec::new();
    let mut placed_blocks = 0usize;
    paginator.continuous_horizontal_frame =
        continuous_horizontal_frame(plan, false, 0, section_idx);

    // Balancing belongs to the page a section's column region opens on: a
    // pass from the document start balances the first section, and a resumed
    // pass rebalances only when its checkpoint's page is that page.
    let balances = if start_index == 0 {
        section_balances_columns(plan, 0, initial_config)
    } else {
        paginator.balances_region()
    };
    if balances {
        hooks::balance_terminal_continuous_text_columns_with_marks(
            measured,
            paginator,
            section_start(plan, section_idx),
            plan.break_indices
                .get(section_idx)
                .copied()
                .unwrap_or(measured.len()),
            &plan.section_marks,
        )?;
        paginator.mark_balanced_region();
    }

    let mut keep_run: Option<KeepRun<'_>> = None;
    let mut hoisted_run: Option<HoistedRun> = None;
    for (i, mb) in measured.iter().enumerate().skip(start_index) {
        crate::docx_layout::progress::tick();
        let section_mark = plan.section_marks[i];
        let mut checkpointed_page = None;
        if let Some((page_index, page_number, flow)) = paginator.clean_page_start() {
            let checkpoint = LayoutCheckpoint {
                block_index: i,
                section_index: section_idx,
                page_index: page_index_offset + page_index,
                page_number,
                flow,
            };
            if let Some(converged) =
                convergence.and_then(|value| value.retained_match(&checkpoint, None))
            {
                paginator.truncate_pages(page_index);
                return Ok(PlacementOutcome {
                    checkpoints,
                    placed_blocks,
                    converged: Some(converged),
                });
            }
            checkpointed_page = Some(page_index);
            checkpoints.push(checkpoint);
        }
        let anchor_run = match &mb.block {
            LayoutBlock::Paragraph(_) => hoisted_run.take(),
            LayoutBlock::Shape(shape) if shape.position.is_some() => None,
            _ => {
                hoisted_run = None;
                None
            }
        };
        let page_before_keep = anchor_run.is_some().then(|| {
            let state_idx = paginator.get_current();
            paginator.state(state_idx).page_index
        });
        let first_page = paginator.pages.len().saturating_sub(1);
        let fragments_before = paginator.page_fragment_counts(first_page);
        // pageBreakBefore, or a hard page-break run, forces a fresh page and
        // keeps the paragraph's space-before net of the previous space-after
        if !section_mark && let Some(authored) = hooks::breaks_before_block(&mb.block)? {
            paginator.force_authored_page_break(authored.keeps_leading_spacing());
        }

        let mut keep_with_next_after = None;
        if !section_mark
            && let Some((_, whole_group)) =
                plan.keep_with_next.groups_by_head.range(..=i).next_back()
            && i <= whole_group.tail_index
        {
            let state_idx = paginator.get_current();
            let page_content_height =
                paginator.state(state_idx).content_limit - paginator.state(state_idx).content_top;
            let page_has_content = paginator.page_fragment_count(state_idx) > 0;
            // between float bands a table row's first slice may not share a gap
            // with the run, so a table follower keeps its whole first row there
            let split_first_row = !paginator.has_float_bands();
            let every_cell_starts = split_first_row && !paginator.next_page_may_be_shorter();
            let droppable = can_drop_lead_skip(paginator);
            let fresh_top = at_fresh_page_top(paginator, page_index_offset);
            let (lead_skip, fresh_lead_skip) = match (&mb.block, &mb.measure) {
                (LayoutBlock::Paragraph(block), BlockExtent::Paragraph(measure))
                    if droppable && !paragraph_can_split(block, measure) =>
                {
                    let kept = paginator
                        .leading_spacing(get_spacing_before(block))
                        .max(paginator.state(state_idx).deferred_spacing);
                    (
                        if fresh_top {
                            removable_lead_skip(&measured[..i], block, measure, kept)
                        } else {
                            0.0
                        },
                        removable_lead_skip(&measured[..i], block, measure, 0.0),
                    )
                }
                _ => (0.0, 0.0),
            };
            if keep_run
                .as_ref()
                .is_none_or(|run| run.head_index() != whole_group.head_index)
            {
                keep_run = Some(KeepRun::new(whole_group, measured)?);
            }
            let run = keep_run.as_mut().unwrap();
            run.starting_at(i);
            let heights = run.heights(
                measured,
                |before| paginator.leading_spacing(before),
                paginator.state(state_idx).deferred_spacing,
                page_content_height,
                split_first_row,
                every_cell_starts,
                lead_skip,
                fresh_lead_skip,
            );
            if let (LayoutBlock::Paragraph(block), BlockExtent::Paragraph(measure)) =
                (&mb.block, &mb.measure)
                && let Some((group_height, fresh_page_height, group_trailing)) = heights
            {
                let leading = paginator
                    .leading_spacing(get_spacing_before(block))
                    .max(paginator.state(state_idx).deferred_spacing);
                if paragraph_can_split(block, measure) && fresh_page_height <= page_content_height {
                    keep_with_next_after = Some((
                        (group_height + lead_skip
                            - leading
                            - paragraph_min_trailing_slice(block, measure))
                        .max(0.0),
                        group_trailing,
                    ));
                }
                let must_advance = !paragraph_can_split(block, measure)
                    && hooks::keep_with_next_group_must_advance_from(
                        group_height,
                        fresh_page_height,
                        paginator.get_available_height()
                            - if paginator.allows_trailing_leading() {
                                0.0
                            } else {
                                group_trailing
                            },
                        paginator.get_column_capacity_with_trailing(group_trailing)
                            - group_trailing,
                        page_has_content,
                    )?;
                if must_advance {
                    if paginator.has_float_bands() {
                        paginator.ensure_fits_with_trailing(
                            group_height + group_trailing,
                            group_trailing,
                        );
                    } else {
                        loop {
                            let idx = paginator.advance_for_overflow();
                            if paginator.state(idx).column_index == 0
                                || fresh_page_height <= paginator.get_available_height()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }

        let anchors_follow = !section_mark
            && page_before_keep.is_some_and(|page| {
                let state_idx = paginator.get_current();
                paginator.state(state_idx).page_index == page
            })
            && first_line_overflows(mb, paginator);
        match &mb.block {
            LayoutBlock::Paragraph(block) => {
                let BlockExtent::Paragraph(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutParagraph: expected paragraph measure".into(),
                    ));
                };
                let lead_skip = if section_mark {
                    0.0
                } else {
                    stale_lead_skip(&measured[..i], block, measure, paginator, page_index_offset)
                };
                layout_paragraph(
                    block,
                    measure,
                    paginator,
                    section_mark,
                    lead_skip,
                    keep_with_next_after,
                )?;
            }

            LayoutBlock::Table(block) => {
                let BlockExtent::Table(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutTable: expected table measure".into(),
                    ));
                };
                if block.floating.is_some() {
                    let content_width = paginator.get_content_width();
                    hooks::layout_floating_table(block, measure, paginator, content_width)?;
                } else {
                    hooks::layout_table(block, measure, paginator)?;
                }
            }

            LayoutBlock::Image(block) => {
                let BlockExtent::Image(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutImage: expected image measure".into(),
                    ));
                };
                layout_image(block, measure, paginator);
            }

            LayoutBlock::Shape(block) => {
                let BlockExtent::Shape(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutShape: expected shape measure".into(),
                    ));
                };
                layout_shape(block, measure, paginator);
                if is_paragraph_relative(block) && !follows_authored_break(&measured[..i]) {
                    let state_idx = paginator.get_current();
                    let page_index = paginator.state(state_idx).page_index;
                    let fragment_index = paginator.pages[page_index].fragments.len() - 1;
                    let run = hoisted_run.get_or_insert_with(|| HoistedRun {
                        page_index,
                        shapes: Vec::new(),
                    });
                    if run.page_index != page_index {
                        run.page_index = page_index;
                        run.shapes.clear();
                    }
                    run.shapes.push((i, fragment_index));
                }
            }

            LayoutBlock::Chart(block) => {
                let BlockExtent::Chart(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutChart: expected chart measure".into(),
                    ));
                };
                layout_chart(block, measure, paginator);
            }

            LayoutBlock::TextBox(block) => {
                let BlockExtent::TextBox(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutTextBox: expected textBox measure".into(),
                    ));
                };
                layout_text_box(block, measure, paginator);
            }

            LayoutBlock::Reserved(block) => {
                let BlockExtent::Image(measure) = &mb.measure else {
                    return Err(LayoutError::Invalid(
                        "layoutReserved: expected image measure".into(),
                    ));
                };
                layout_reserved(block, measure, paginator);
            }

            LayoutBlock::PageBreak(_) => {
                paginator.force_authored_page_break(false);
            }

            LayoutBlock::ColumnBreak(_) => {
                paginator.force_column_break();
            }

            LayoutBlock::SectionBreak(block) => {
                // the NEXT section's columns and its own start type
                let next_type = break_type_after_section(plan, section_idx);
                let restart = plan.section_page_restart(section_idx + 1);
                let next_section_config = plan
                    .section_configs
                    .get(section_idx + 1)
                    .cloned()
                    .unwrap_or_else(|| initial_config.clone());
                let restart_starts_page = restart.is_some()
                    && crate::docx_layout::section_breaks::restart_starts_page(
                        paginator,
                        &next_section_config,
                        next_type,
                    );
                let parity_restart = match next_type {
                    Some(SectionBreakType::OddPage | SectionBreakType::EvenPage) => {
                        restart.map(|restart| restart.start)
                    }
                    _ => None,
                };
                let next_type = match (next_type, restart) {
                    (Some(SectionBreakType::OddPage | SectionBreakType::EvenPage), _) => next_type,
                    (_, Some(restart)) if restart.align_parity && restart_starts_page => {
                        Some(if paginator.physical_parity_is_odd(restart.start) {
                            SectionBreakType::OddPage
                        } else {
                            SectionBreakType::EvenPage
                        })
                    }
                    _ => next_type,
                };
                let opened_column_region = hooks::handle_section_break(
                    block,
                    paginator,
                    &next_section_config,
                    next_type,
                    parity_restart,
                )?;
                paginator.set_section_index(section_idx + 1);
                if let Some(restart) = restart
                    && restart_starts_page
                {
                    paginator.restart_page_numbering(restart.start);
                }

                let next_break_index = plan.break_indices.get(section_idx + 1).copied();
                if opened_column_region
                    && next_section_config
                        .columns
                        .as_ref()
                        .map_or(1.0, |c| c.count)
                        > 1.0
                    && !section_ends_with_next_column(plan, section_idx + 1)
                {
                    hooks::balance_terminal_continuous_text_columns_with_marks(
                        measured,
                        paginator,
                        i + 1,
                        next_break_index.unwrap_or(measured.len()),
                        &plan.section_marks,
                    )?;
                    paginator.mark_balanced_region();
                }

                section_idx += 1;
                paginator.continuous_horizontal_frame = continuous_horizontal_frame(
                    plan,
                    paginator.continuous_horizontal_frame,
                    section_idx - 1,
                    section_idx,
                );
            }

            LayoutBlock::Unsupported => {
                return Err(LayoutError::Unsupported("unknown block kind".into()));
            }
        }

        placed_blocks += 1;
        let fragments_after = paginator.page_fragment_counts(first_page);
        let first_changed_page = fragments_after
            .iter()
            .enumerate()
            .find_map(|(page, count)| {
                let before = fragments_before.get(page).copied().unwrap_or(0);
                (*count > before).then_some((first_page + page, before))
            });
        if anchors_follow
            && let Some(run) = &anchor_run
            && let Some(paragraph_start) = first_changed_page
        {
            let placed_fragments: usize = fragments_after
                .iter()
                .enumerate()
                .map(|(page, count)| {
                    count.saturating_sub(fragments_before.get(page).copied().unwrap_or(0))
                })
                .sum();
            relocate_hoisted_run(run, measured, paginator, paragraph_start, placed_fragments);
        }
        if let Some((page_index, 0)) = first_changed_page
            && anchor_run.is_none()
            && checkpointed_page != Some(page_index)
            && (!matches!(mb.block, LayoutBlock::Paragraph(_))
                || fragments_after[page_index - first_page] == 1
                || pristine_paragraph_start(i, measured, &paginator.pages[page_index]))
            && paginator
                .current_page_start()
                .is_some_and(|(current, _, _)| current == page_index)
        {
            let (_, page_number, flow) = paginator
                .current_page_start()
                .expect("current page was checked above");
            let checkpoint = LayoutCheckpoint {
                block_index: i,
                section_index: section_idx,
                page_index: page_index_offset + page_index,
                page_number,
                flow,
            };
            if let Some(converged) = convergence.and_then(|value| {
                value.retained_match(
                    &checkpoint,
                    paginator.pages[page_index]
                        .opening_fragment_geometry
                        .as_deref(),
                )
            }) {
                paginator.truncate_pages(page_index);
                return Ok(PlacementOutcome {
                    checkpoints,
                    placed_blocks,
                    converged: Some(converged),
                });
            }
            checkpoints.push(checkpoint);
        }
    }

    Ok(PlacementOutcome {
        checkpoints,
        placed_blocks,
        converged: None,
    })
}

/// The trailing run of `placed`'s pages, never its first, that each hold only
/// blocks outside `dirty` and are, as placement gives them, the retained page
/// at their place before the convergence point once refreshed as a retained
/// page is: those refreshed retained pages, in page order.
fn settled_trailing_pages(
    placed: &[crate::docx_layout::types::Page],
    retained_before_convergence: &[crate::docx_layout::types::Page],
    measured: &[MeasuredBlock],
    dirty: &[usize],
) -> Vec<crate::docx_layout::types::Page> {
    let pages = placed.get(1..).unwrap_or_default();
    let mut settled: Vec<_> = pages
        .iter()
        .zip(first_blocks(pages, measured))
        .rev()
        .zip(retained_before_convergence.iter().rev())
        .map_while(|((next, start), retained)| {
            settled_as_retained(next, start?, retained, measured, dirty)
        })
        .collect();
    settled.reverse();
    settled
}

/// The index in `measured` of the block of each page's first fragment. Pages hold blocks in
/// document order, so each page's search starts at the block the page before it starts with and
/// the pages share one scan; a block before that, which an out-of-order fragment could name, is
/// looked for behind it.
fn first_blocks(pages: &[crate::docx_layout::types::Page], measured: &[MeasuredBlock]) -> Vec<Option<usize>> {
    let mut from = 0;
    pages
        .iter()
        .map(|page| {
            let (id, _) = fragment_source(page.fragments.first()?);
            let named = |block: &MeasuredBlock| block.block.block_id() == Some(id);
            let found = measured[from..]
                .iter()
                .position(named)
                .map(|index| from + index)
                .or_else(|| measured[..from].iter().position(named))?;
            from = from.max(found);
            Some(found)
        })
        .collect()
}

/// `retained` refreshed from its blocks as a retained page after convergence
/// is, when `next`, placed afresh, holds only blocks outside `dirty` and is
/// that page as placement gives it, so its display is the retained one moved.
/// `start` is the index in `measured` of the block of `next`'s first fragment.
fn settled_as_retained(
    next: &crate::docx_layout::types::Page,
    start: usize,
    retained: &crate::docx_layout::types::Page,
    measured: &[MeasuredBlock],
    dirty: &[usize],
) -> Option<crate::docx_layout::types::Page> {
    if next.fragments.len() != retained.fragments.len() {
        return None;
    }
    let walk = || ReusedBlocks {
        next: start,
        current: Some(start),
    };
    let (mut next_blocks, mut retained_blocks) = (walk(), walk());
    let mut refreshed = retained.clone();
    for (fragment, retained) in next.fragments.iter().zip(&mut refreshed.fragments) {
        let block = next_blocks.block(fragment, measured)?;
        let clean = next_blocks
            .current
            .is_some_and(|index| dirty.binary_search(&index).is_err());
        if !clean
            || !retained_blocks
                .block(retained, measured)
                .is_some_and(|retained| std::ptr::eq(retained, block))
        {
            return None;
        }
        refresh_reused_fragment(retained, block, true);
    }
    let shape_offsets_match =
        next.fragments
            .iter()
            .zip(&refreshed.fragments)
            .all(|pair| match pair {
                (Fragment::Shape(next), Fragment::Shape(refreshed)) => {
                    next.wrap_offset_x == refreshed.wrap_offset_x
                }
                _ => true,
            });
    // What placement gives a page; the section, region and note stamps that
    // later passes add are a function of the page index and these.
    let matches = shape_offsets_match
        && next.number == refreshed.number
        && next.float_bands == refreshed.float_bands
        && next.opening_fragment_geometry == refreshed.opening_fragment_geometry
        && next.margins == refreshed.margins
        && next.body_margins == refreshed.body_margins
        && next.body_anchor_margins == refreshed.body_anchor_margins
        && next.size == refreshed.size
        && next.orientation == refreshed.orientation
        && next.region_section_index == refreshed.region_section_index
        && next.footnote_reserved_height == refreshed.footnote_reserved_height
        && next.columns == refreshed.columns
        && next.parity_filler == refreshed.parity_filler
        && serde_json::to_vec(&next.fragments).is_ok_and(|encoded| {
            serde_json::to_vec(&refreshed.fragments).is_ok_and(|other| other == encoded)
        });
    matches.then_some(refreshed)
}

fn block_id_key(id: &crate::docx_layout::types::BlockId) -> String {
    serde_json::to_string(id).expect("block ids always serialize")
}

/// A fragment's block id, and whether it continues that block's previous fragment.
fn fragment_source(fragment: &Fragment) -> (&crate::docx_layout::types::BlockId, bool) {
    match fragment {
        Fragment::Paragraph(fragment) => {
            (&fragment.block_id, fragment.carried_from_prev == Some(true))
        }
        Fragment::Table(fragment) => (&fragment.block_id, fragment.carried_from_prev == Some(true)),
        Fragment::Image(fragment) => (&fragment.block_id, false),
        Fragment::Shape(fragment) => (&fragment.block_id, false),
        Fragment::Chart(fragment) => (&fragment.block_id, false),
        Fragment::TextBox(fragment) => (&fragment.block_id, false),
        Fragment::Reserved(fragment) => (&fragment.block_id, false),
    }
}

/// Walks a reused page range's fragments alongside the blocks placed on it,
/// which follow in block order from the convergence checkpoint's block.
struct ReusedBlocks {
    next: usize,
    current: Option<usize>,
}

impl ReusedBlocks {
    /// The block `fragment` was placed from: the current block for a continued
    /// fragment, else the next block carrying its id.
    fn block<'a>(
        &mut self,
        fragment: &Fragment,
        measured: &'a [MeasuredBlock],
    ) -> Option<&'a MeasuredBlock> {
        let (id, continued) = fragment_source(fragment);
        let index = if continued {
            self.current
                .filter(|&index| measured[index].block.block_id() == Some(id))?
        } else {
            self.next
                + measured
                    .get(self.next..)?
                    .iter()
                    .position(|block| block.block.block_id() == Some(id))?
        };
        self.current = Some(index);
        self.next = index + 1;
        Some(&measured[index])
    }
}

/// Retained pages keep their geometry, but an earlier edit moves the document
/// positions of the blocks they hold. Each fragment takes its block's new range,
/// and a paragraph fragment moves its resolved run slices by its position delta
/// where they agree with the new block; anything else, and every fragment after
/// one whose block is not found in order, is resolved again.
fn refresh_reused_page_ranges(
    pages: &mut [crate::docx_layout::types::Page],
    ranges: &[(std::ops::Range<usize>, usize)],
    measured: &[MeasuredBlock],
) {
    let mut by_id: Option<std::collections::HashMap<String, &MeasuredBlock>> = None;
    for (range, first_block) in ranges {
        let mut walk = Some(ReusedBlocks {
            next: *first_block,
            current: None,
        });
        for fragment in pages[range.clone()]
            .iter_mut()
            .flat_map(|page| page.fragments.iter_mut())
        {
            if let Some(block) = walk
                .as_mut()
                .and_then(|walk| walk.block(fragment, measured))
            {
                refresh_reused_fragment(fragment, block, true);
                continue;
            }
            walk = None;
            let blocks = by_id.get_or_insert_with(|| {
                measured
                    .iter()
                    .filter_map(|measured| {
                        measured
                            .block
                            .block_id()
                            .map(|id| (block_id_key(id), measured))
                    })
                    .collect()
            });
            if let Some(block) = blocks.get(&block_id_key(fragment_source(fragment).0)) {
                refresh_reused_fragment(fragment, block, false);
            }
        }
    }
}

fn refresh_reused_fragment(fragment: &mut Fragment, measured: &MeasuredBlock, movable: bool) {
    match (fragment, &measured.block, &measured.measure) {
        (
            Fragment::Paragraph(fragment),
            LayoutBlock::Paragraph(block),
            BlockExtent::Paragraph(extent),
        ) => {
            let range = get_paragraph_fragment_pm_range(
                block,
                extent,
                fragment.from_line,
                fragment.to_line,
            );
            let moved = movable && move_resolved_lines(fragment, block, extent, range);
            (fragment.pm_start, fragment.pm_end) = range;
            if !moved {
                fragment.resolved_lines = Some(build_resolved_lines(
                    block,
                    extent,
                    fragment.from_line,
                    fragment.to_line,
                ));
            }
        }
        (Fragment::Table(fragment), LayoutBlock::Table(block), _) => {
            fragment.pm_start = block.pm_start;
            fragment.pm_end = block.pm_end;
        }
        (Fragment::Image(fragment), LayoutBlock::Image(block), _) => {
            fragment.pm_start = block.pm_start;
            fragment.pm_end = block.pm_end;
        }
        (Fragment::Shape(fragment), LayoutBlock::Shape(block), _) => {
            fragment.pm_start = block.pm_start;
            fragment.pm_end = block.pm_end;
            fragment.doc_start = block.doc_start;
            fragment.doc_end = block.doc_end;
        }
        (Fragment::Chart(fragment), LayoutBlock::Chart(block), _) => {
            fragment.pm_start = block.pm_start;
            fragment.pm_end = block.pm_end;
            fragment.doc_start = block.doc_start;
            fragment.doc_end = block.doc_end;
        }
        (Fragment::TextBox(fragment), LayoutBlock::TextBox(block), _) => {
            fragment.pm_start = block.pm_start;
            fragment.pm_end = block.pm_end;
        }
        _ => {}
    }
}

/// A document position whose sum with another stays exact.
fn exact_position(value: f64) -> bool {
    value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_992.0
}

/// `value` moved by `delta`; `None` when either is not an exact position.
fn moved_position(value: Option<f64>, delta: f64) -> Option<Option<f64>> {
    match value {
        None => Some(None),
        Some(value) if exact_position(value) && exact_position(value + delta) => {
            Some(Some(value + delta))
        }
        Some(_) => None,
    }
}

/// Moves a retained fragment's resolved lines by the delta its document range
/// moved by, when both ends moved alike and every run slice, moved, takes the
/// positions the resolver gives it from the new block. False leaves the lines
/// to be resolved again; the lines may then be partly moved.
fn move_resolved_lines(
    fragment: &mut ParagraphFragment,
    block: &ParagraphBlock,
    extent: &ParagraphExtent,
    range: (Option<f64>, Option<f64>),
) -> bool {
    let (Some(start), Some(end), (Some(next_start), Some(next_end))) =
        (fragment.pm_start, fragment.pm_end, range)
    else {
        return false;
    };
    let delta = next_start - start;
    if next_end - end != delta || !exact_position(delta) {
        return false;
    }
    let Some(lines) = extent.lines.get(fragment.from_line..fragment.to_line) else {
        return false;
    };
    let Some(resolved) = fragment
        .resolved_lines
        .as_mut()
        .filter(|resolved| resolved.len() == lines.len())
    else {
        return false;
    };
    lines.iter().zip(resolved).all(|(line, resolved)| {
        let mut segments = resolved.segments.iter_mut();
        (line.head_run..=line.tail_run)
            .filter_map(|index| block.runs.get(index).map(|run| (index, run)))
            .all(|(index, run)| {
                let head = if index == line.head_run {
                    line.head_char
                } else {
                    0
                };
                let tail = (index == line.tail_run).then_some(line.tail_char);
                segments
                    .next()
                    .is_some_and(|segment| move_run_slice(segment, run, head, tail, delta))
            })
            && segments.next().is_none()
    })
}

/// Moves one resolved run slice by `delta` when it is the slice of `run` the
/// resolver takes from UTF-16 offset `head` to the line's `tail` offset, or to
/// the run's end off the line's tail: both its positions, moved, must be the
/// ones that slice takes from the new run. Runs holding positions of their own
/// (an inline shape, an inline control widget) are never moved.
fn move_run_slice(
    segment: &mut ResolvedSegment,
    run: &Run,
    head: usize,
    tail: Option<usize>,
    delta: f64,
) -> bool {
    let ResolvedSegment { run: slice, text } = segment;
    let (start, end, expected) = match (slice, run) {
        (Run::Text(slice), Run::Text(run))
            if slice.inline_sdt_widget.is_none() && run.inline_sdt_widget.is_none() =>
        {
            // A strict slice of a run's text is always shorter than the text.
            let expected = if head == 0 && text.len() == run.text.len() {
                (run.pm_start, run.pm_end)
            } else {
                let end = tail.unwrap_or_else(|| utf16_len(&run.text));
                (
                    run.pm_start.map(|start| start + head as f64),
                    run.pm_start.map(|start| start + end as f64),
                )
            };
            (&mut slice.pm_start, &mut slice.pm_end, expected)
        }
        (Run::Tab(slice), Run::Tab(run)) => (
            &mut slice.pm_start,
            &mut slice.pm_end,
            (run.pm_start, run.pm_end),
        ),
        (Run::LineBreak(slice), Run::LineBreak(run)) => (
            &mut slice.pm_start,
            &mut slice.pm_end,
            (run.pm_start, run.pm_end),
        ),
        (Run::Field(slice), Run::Field(run)) => (
            &mut slice.pm_start,
            &mut slice.pm_end,
            (run.pm_start, run.pm_end),
        ),
        (Run::Image(slice), Run::Image(run))
            if slice.inline_shape.is_none()
                && run.inline_shape.is_none()
                && slice.inline_chart.is_none()
                && run.inline_chart.is_none() =>
        {
            (
                &mut slice.pm_start,
                &mut slice.pm_end,
                (run.pm_start, run.pm_end),
            )
        }
        _ => return false,
    };
    let (Some(moved_start), Some(moved_end)) =
        (moved_position(*start, delta), moved_position(*end, delta))
    else {
        return false;
    };
    if (moved_start, moved_end) != expected {
        return false;
    }
    (*start, *end) = (moved_start, moved_end);
    true
}

// ---------------------------------------------------------------------------
// per-kind placers
// ---------------------------------------------------------------------------

/// Materializes resolved run segments for a fragment line range.
fn build_resolved_lines(
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
    from_line: usize,
    to_line: usize,
) -> Vec<ResolvedLine> {
    let texts = RunTexts::new(block.runs.len());
    let mut resolved = Vec::new();
    for line_index in from_line..to_line {
        let Some(line) = measure.lines.get(line_index) else {
            continue;
        };
        resolved.push(ResolvedLine {
            segments: resolve_line_segments_in(&block.runs, line, &texts),
        });
    }
    resolved
}

fn paragraph_fragment_height(before: f64, lines_height: f64) -> f64 {
    before + lines_height
}

/// Places a paragraph's measured lines, splitting into carried fragments
/// whenever the page or column runs out of room.
///
/// Lines are fitted greedily, and a fragment always takes at least one line so
/// an oversized line cannot stall the walk. A line's `floatSkipBefore` counts
/// toward the fragment height, which is what makes following blocks flow below
/// the float instead of over it.
///
/// Two rules can move lines before they are placed. `w:keepLines` advances to a
/// fresh column when the whole paragraph fits a column but not the space left
/// here. Widow and orphan control keeps two- and three-line paragraphs together
/// unless they turn `w:widowControl` off. For longer paragraphs, a lone opening
/// line moves the paragraph on when two lines would fit there, and a lone trailing line is
/// avoided by pushing one more line down, provided the fragment keeps more than
/// two.
///
/// Spacing before is charged to the first fragment only and spacing after to
/// the last, and each fragment carries its own document range and resolved run
/// slices.
fn layout_paragraph(
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
    paginator: &mut Paginator,
    section_mark: bool,
    dropped_lead_skip: f64,
    keep_with_next_after: Option<(f64, f64)>,
) -> Result<(), LayoutError> {
    // an unknown run kind can't be re-emitted faithfully in resolved lines
    if block.runs.iter().any(|r| matches!(r, Run::Unsupported)) {
        return Err(LayoutError::Unsupported("unknown run kind".into()));
    }

    let lines = &measure.lines;
    if lines.is_empty() {
        let (space_before, space_after) = if section_mark {
            (0.0, 0.0)
        } else {
            (get_spacing_before(block), get_spacing_after(block))
        };
        let state_idx = paginator.get_current();
        let column_index = paginator.state(state_idx).column_index;
        let pen_y = paginator.state(state_idx).pen_y;

        let fragment = ParagraphFragment {
            horizontal_frame: None,
            block_id: block.id.clone(),
            x: paginator.get_column_x(column_index),
            y: pen_y + paginator.leading_spacing(space_before),
            width: paginator.get_content_width(),
            height: 0.0,
            from_line: 0,
            to_line: 0,
            pm_start: block.pm_start,
            pm_end: block.pm_end,
            carried_from_prev: None,
            carried_to_next: None,
            resolved_lines: Some(Vec::new()),
        };

        if section_mark {
            paginator.push_section_mark(fragment);
        } else {
            paginator.add_fragment(
                Fragment::Paragraph(fragment),
                0.0,
                space_before,
                space_after,
            );
        }
        return Ok(());
    }

    let space_before = get_spacing_before(block);
    let space_after = get_spacing_after(block);
    let paragraph_height = lines.iter().fold(0.0, |sum, line| {
        sum + line.line_height + line.float_skip_before.unwrap_or(0.0)
    }) - dropped_lead_skip;
    let widow_control = paragraph_widow_control(block, measure);

    if paragraph_is_unbreakable(block, measure) {
        let state_idx = paginator.get_current();
        let state = paginator.state(state_idx);
        let required = paginator
            .leading_spacing(space_before)
            .max(state.deferred_spacing)
            + paragraph_height;
        let trailing = trailing_leading(block, lines.last().unwrap());
        let capacity = paginator.get_column_capacity_with_trailing(trailing);
        let allowance = if paginator.allows_trailing_leading() {
            trailing
        } else {
            0.0
        };
        if paragraph_height <= capacity && required - allowance > paginator.get_available_height() {
            paginator.ensure_fits_with_trailing(required, trailing);
        }
    }

    let mut current_line_index = 0usize;

    while current_line_index < lines.len() {
        if paginator.has_float_bands() {
            let state_idx = paginator.get_current();
            let before = if current_line_index == 0 {
                paginator
                    .leading_spacing(space_before)
                    .max(paginator.state(state_idx).deferred_spacing)
            } else {
                0.0
            };
            paginator.ensure_fits_with_trailing(
                paragraph_fragment_height(
                    before,
                    lines[current_line_index].line_height
                        + lines[current_line_index].float_skip_before.unwrap_or(0.0),
                ),
                trailing_leading(block, &lines[current_line_index]),
            );
        }
        let state_idx = paginator.get_current();
        let deferred_spacing = paginator.state(state_idx).deferred_spacing;
        let column_index = paginator.state(state_idx).column_index;

        // Reserve leading space before fitting the first fragment.
        let reserved_before = if current_line_index == 0 {
            paginator
                .leading_spacing(space_before)
                .max(deferred_spacing)
        } else {
            0.0
        };
        let available_height = paginator.get_available_height();
        let has_float_bands = paginator.has_float_bands();
        let (fit_before, available_for_lines) = if has_float_bands {
            (reserved_before, available_height)
        } else {
            (0.0, available_height - reserved_before)
        };

        // greedy fit; a fragment always takes at least one line
        let mut lines_height = 0.0f64;
        let mut fitting_lines = 0usize;

        for (line_index, line) in lines.iter().enumerate().skip(current_line_index) {
            // floatSkipBefore counts toward fragment height so following
            // blocks flow below the float, not over it
            let line_height = line.line_height + line.float_skip_before.unwrap_or(0.0)
                - if line_index == 0 {
                    dropped_lead_skip
                } else {
                    0.0
                };
            let total_with_line = lines_height + line_height;

            let trailing = if paginator.allows_trailing_leading() {
                trailing_leading(block, line)
            } else {
                0.0
            };
            if paragraph_fragment_height(fit_before, total_with_line - trailing)
                <= available_for_lines
                || fitting_lines == 0
            {
                lines_height = total_with_line;
                fitting_lines += 1;
            } else {
                break;
            }
        }

        let remaining_after = lines.len() - (current_line_index + fitting_lines);
        let mut pushed_widow = false;
        let mut pushed_keep = false;
        if widow_control && remaining_after > 0 {
            if current_line_index == 0 && fitting_lines == 1 {
                let trailing = trailing_leading(block, &lines[1]);
                let capacity = paginator.get_column_capacity_with_trailing(trailing);
                let first_two_height =
                    slice_fit_height(block, &lines[..2]) + trailing - dropped_lead_skip;
                let required = paragraph_fragment_height(reserved_before, first_two_height);
                if required <= capacity {
                    let pen_y = paginator.state(state_idx).pen_y;
                    let next_idx = if has_float_bands {
                        paginator.ensure_fits_with_trailing(required, trailing)
                    } else {
                        paginator.advance_for_overflow()
                    };
                    let next = paginator.state(next_idx);
                    if next_idx != state_idx
                        || next.column_index != column_index
                        || next.pen_y > pen_y
                    {
                        continue;
                    }
                }
            }
            if remaining_after == 1 && fitting_lines > 2 {
                fitting_lines -= 1;
                // at a float band the space below it still takes the line, and
                // balancing chose its column depth with the line kept here
                let tail = slice_fit_height(block, &lines[current_line_index + fitting_lines..]);
                pushed_widow = !has_float_bands
                    && !paginator.balances_region()
                    && tail <= paginator.get_column_capacity();
                let removed = &lines[current_line_index + fitting_lines];
                lines_height -= removed.line_height + removed.float_skip_before.unwrap_or(0.0);
            }
        }

        if current_line_index + fitting_lines == lines.len()
            && let Some((after, trailing)) = keep_with_next_after.filter(|(after, _)| *after > 0.0)
            && paragraph_fragment_height(
                reserved_before,
                lines_height
                    + after
                    + if paginator.allows_trailing_leading() {
                        0.0
                    } else {
                        trailing
                    },
            ) > available_height
        {
            let trailing_lines = if paragraph_is_unbreakable(block, measure) {
                lines.len()
            } else if widow_control {
                2
            } else {
                1
            };
            let prefix = (lines.len() - current_line_index).saturating_sub(trailing_lines);
            if prefix == 0 || (current_line_index == 0 && widow_control && prefix < 2) {
                let required = paragraph_fragment_height(reserved_before, lines_height + after);
                if required - reserved_before
                    <= paginator.get_column_capacity_with_trailing(trailing) - trailing
                    && paginator.page_fragment_count(state_idx) > 0
                {
                    let pen_y = paginator.state(state_idx).pen_y;
                    let next_idx = if has_float_bands {
                        paginator.ensure_fits_with_trailing(required + trailing, trailing)
                    } else {
                        paginator.advance_for_overflow()
                    };
                    let next = paginator.state(next_idx);
                    if next_idx != state_idx
                        || next.column_index != column_index
                        || next.pen_y > pen_y
                    {
                        continue;
                    }
                }
            } else {
                fitting_lines = prefix;
                lines_height = lines[current_line_index..current_line_index + fitting_lines]
                    .iter()
                    .map(|line| line.line_height + line.float_skip_before.unwrap_or(0.0))
                    .sum::<f64>()
                    - if current_line_index == 0 {
                        dropped_lead_skip
                    } else {
                        0.0
                    };
                pushed_keep = true;
            }
        }

        let is_first_fragment = current_line_index == 0;
        let paint_skip = if is_first_fragment {
            dropped_lead_skip
        } else {
            0.0
        };
        let is_last_fragment = current_line_index + fitting_lines >= lines.len();
        let effective_space_before = if is_first_fragment { space_before } else { 0.0 };
        let effective_space_after = if is_last_fragment { space_after } else { 0.0 };
        let (pm_start, pm_end) = get_paragraph_fragment_pm_range(
            block,
            measure,
            current_line_index,
            current_line_index + fitting_lines,
        );

        let fragment = Fragment::Paragraph(ParagraphFragment {
            horizontal_frame: None,
            block_id: block.id.clone(),
            x: paginator.get_column_x(column_index),
            y: 0.0, // set by add_fragment
            width: paginator.get_content_width(),
            height: lines_height + paint_skip,
            from_line: current_line_index,
            to_line: current_line_index + fitting_lines,
            pm_start,
            pm_end,
            carried_from_prev: Some(!is_first_fragment),
            carried_to_next: Some(!is_last_fragment),
            resolved_lines: Some(build_resolved_lines(
                block,
                measure,
                current_line_index,
                current_line_index + fitting_lines,
            )),
        });

        paginator.add_fragment_with_trailing(
            fragment,
            lines_height,
            effective_space_before,
            effective_space_after,
            trailing_leading(block, &lines[current_line_index + fitting_lines - 1]),
        );
        if paint_skip > 0.0 {
            // Painting still reads the measured skip; only its origin compensates.
            paginator
                .pages
                .last_mut()
                .and_then(|page| page.fragments.last_mut())
                .expect("a paragraph was just added")
                .shift_y(-paint_skip);
        }

        current_line_index += fitting_lines;

        // leftover lines: move the pen to a column/page with room for the next;
        // a line widow control pushed down still fits here, so break anyway
        if pushed_keep && has_float_bands {
            let (after, trailing) = keep_with_next_after.unwrap_or((0.0, 0.0));
            paginator.ensure_fits_with_trailing(
                paragraph_min_trailing_slice(block, measure) + after + trailing,
                trailing,
            );
        } else if pushed_widow || pushed_keep {
            paginator.advance_for_overflow();
        } else if current_line_index < lines.len() {
            paginator.ensure_fits_with_trailing(
                lines[current_line_index].line_height
                    + lines[current_line_index].float_skip_before.unwrap_or(0.0),
                trailing_leading(block, &lines[current_line_index]),
            );
        }
    }

    Ok(())
}

fn can_drop_lead_skip(paginator: &mut Paginator) -> bool {
    use crate::docx_layout::column_balancing::ColumnBalancePaginator as _;
    paginator.columns().count <= 1.0 && !paginator.has_float_bands() && !paginator.balances_region()
}

fn at_fresh_page_top(paginator: &mut Paginator, page_index_offset: usize) -> bool {
    let state_idx = paginator.get_current();
    let state = paginator.state(state_idx);
    state.page_index + page_index_offset > 0
        && state.column_index == 0
        && state.pen_y == state.content_top
}

/// `kept_spacing` is the space-before placement keeps above the first line.
fn removable_lead_skip(
    preceding: &[MeasuredBlock],
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
    kept_spacing: f64,
) -> f64 {
    let Some(first) = measure.lines.first() else {
        return 0.0;
    };
    let Some(skip) = first.float_skip_before.filter(|skip| *skip > 0.0) else {
        return 0.0;
    };
    let decorated = block
        .attrs
        .as_ref()
        .is_some_and(|attrs| attrs.shading.is_some() || attrs.borders.is_some());
    let floats_inline = block.runs.iter().any(|run| match run {
        Run::Image(image) => {
            image.position.is_some() || image.display_mode.as_deref() == Some("float")
        }
        _ => false,
    });
    if decorated
        || floats_inline
        || owns_float_over_first_line(preceding, kept_spacing + first.line_height)
    {
        0.0
    } else {
        skip
    }
}

/// Clearance left on an earlier page, excluded from first-fragment fitting.
fn stale_lead_skip(
    preceding: &[MeasuredBlock],
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
    paginator: &mut Paginator,
    page_index_offset: usize,
) -> f64 {
    let skip = removable_lead_skip(preceding, block, measure, 0.0);
    if skip == 0.0 || !can_drop_lead_skip(paginator) {
        return 0.0;
    }
    let state_idx = paginator.get_current();
    let state = paginator.state(state_idx);
    let slice = paragraph_min_leading_slice(block, measure);
    let need = paginator
        .leading_spacing(get_spacing_before(block))
        .max(state.deferred_spacing)
        + slice;
    // A slice that overflows even a fresh column splits where it stands; the
    // break itself spends the leading spacing.
    if need > paginator.get_available_height() && slice - skip <= paginator.get_column_capacity() {
        paginator.ensure_fits(need);
    }
    if !at_fresh_page_top(paginator, page_index_offset) || !can_drop_lead_skip(paginator) {
        return 0.0;
    }
    let state_idx = paginator.get_current();
    let kept = paginator
        .leading_spacing(get_spacing_before(block))
        .max(paginator.state(state_idx).deferred_spacing);
    removable_lead_skip(preceding, block, measure, kept)
}

/// Whether a float the paragraph anchors ahead of itself starts above the foot
/// of its unskipped first line, `line_foot` below the paragraph top; one it
/// cannot place, or a floating table or image, is assumed to.
fn owns_float_over_first_line(preceding: &[MeasuredBlock], line_foot: f64) -> bool {
    preceding
        .iter()
        .rev()
        .map_while(|measured| match &measured.block {
            LayoutBlock::Shape(shape) if shape.position.is_some() => Some(Some(shape)),
            LayoutBlock::TextBox(text_box) if is_floating_text_box_block(text_box) => Some(None),
            LayoutBlock::Table(table) if table.floating.is_some() => Some(None),
            LayoutBlock::Image(image) if is_anchored_image(image) => Some(None),
            _ => None,
        })
        .any(|shape| {
            let Some(shape) = shape else {
                return true;
            };
            if !matches!(
                shape.wrap_type.as_deref(),
                Some("square" | "tight" | "through" | "topAndBottom")
            ) {
                return false;
            }
            let vertical = shape
                .position
                .as_ref()
                .and_then(|position| position.vertical.as_ref());
            match vertical {
                Some(axis)
                    if axis.align.is_none()
                        && matches!(axis.relative_to.as_deref(), Some("paragraph" | "line")) =>
                {
                    let top = shape.wrap_distances.as_ref().map_or(0.0, |gap| gap.top);
                    axis.pos_offset.unwrap_or(0.0) - top < line_foot
                }
                _ => true,
            }
        })
}

/// Places inline images in flow and anchored images over the page.
fn layout_image(block: &ImageBlock, measure: &ImageExtent, paginator: &mut Paginator) {
    if is_anchored_image(block) {
        layout_anchored_image(block, measure, paginator);
        return;
    }

    let state_idx = paginator.ensure_fits(measure.height);
    let column_index = paginator.state(state_idx).column_index;

    let fragment = Fragment::Image(ImageFragment {
        block_id: block.id.clone(),
        x: paginator.get_column_x(column_index),
        y: 0.0, // set by add_fragment
        width: measure.width,
        height: measure.height,
        pm_start: block.pm_start,
        pm_end: block.pm_end,
        is_anchored: None,
        z_index: None,
    });

    paginator.add_fragment(fragment, measure.height, 0.0, 0.0);
}

/// Places reserved space like an inline image block, clipped to the column it
/// lands in.
fn layout_reserved(block: &ReservedBlock, measure: &ImageExtent, paginator: &mut Paginator) {
    let mut state_idx = paginator.ensure_fits(measure.height);
    let mut height = measure.height;
    if let Some(lead) = block.page_lead.filter(|lead| *lead > 0.0) {
        let state = paginator.state(state_idx);
        if state.pen_y <= state.content_top {
            height += lead;
            state_idx = paginator.ensure_fits(height);
        }
    }
    let column_index = paginator.state(state_idx).column_index;
    let height = height.min(paginator.get_column_capacity()).max(0.0);
    let fragment = Fragment::Reserved(ReservedFragment {
        block_id: block.id.clone(),
        x: paginator.get_column_x(column_index),
        y: 0.0,
        width: measure
            .width
            .min(paginator.column_width().max(0.0))
            .max(0.0),
        height,
    });
    paginator.add_fragment(fragment, height, 0.0, 0.0);
}

/// Places anchored shapes at page coordinates.
fn layout_shape(block: &ShapeBlock, measure: &ShapeExtent, paginator: &mut Paginator) {
    if block.position.is_some() {
        if block.scene.is_some()
            && shape_has_text(block)
            && let Some(position) = &block.position
            && !position.use_simple_pos.unwrap_or(false)
            && let Some(vertical) = &position.vertical
            && matches!(vertical.relative_to.as_deref(), Some("paragraph" | "line"))
        {
            let required = vertical.pos_offset.unwrap_or(0.0).max(0.0) + measure.height;
            if required <= paginator.get_column_capacity() {
                paginator.ensure_fits(required);
            }
        }
        let (x, y) = resolve_object_position(
            block.position.as_ref(),
            measure.width,
            measure.height,
            paginator,
        );
        let state_idx = paginator.get_current();
        let column_x = paginator.get_column_x(paginator.state(state_idx).column_index);
        paginator.push_fragment_direct(Fragment::Shape(ShapeFragment {
            block_id: block.id.clone(),
            wrap_offset_x: Some(x - column_x),
            x,
            y,
            width: measure.width,
            height: measure.height,
            pm_start: block.pm_start,
            pm_end: block.pm_end,
            doc_start: block.doc_start,
            doc_end: block.doc_end,
            is_anchored: Some(true),
            z_index: Some(if block.behind_doc.unwrap_or(false) {
                -1.0
            } else {
                block.relative_height.unwrap_or(1).clamp(1, 2_147_483_647) as f64
            }),
        }));
        return;
    }
    let state_idx = paginator.ensure_fits(measure.height);
    let column_index = paginator.state(state_idx).column_index;
    let fragment = Fragment::Shape(ShapeFragment {
        block_id: block.id.clone(),
        wrap_offset_x: None,
        x: paginator.get_column_x(column_index),
        y: 0.0,
        width: measure.width,
        height: measure.height,
        pm_start: block.pm_start,
        pm_end: block.pm_end,
        doc_start: block.doc_start,
        doc_end: block.doc_end,
        is_anchored: None,
        z_index: None,
    });
    paginator.add_fragment(fragment, measure.height, 0.0, 0.0);
}

fn shape_has_text(shape: &ShapeBlock) -> bool {
    shape
        .inner_text
        .as_ref()
        .is_some_and(|paragraphs| !paragraphs.is_empty())
        || shape.children.iter().any(shape_has_text)
}

/// Charts use the same bbox placement rule as an in-flow image.
fn layout_chart(block: &ChartBlock, measure: &ChartExtent, paginator: &mut Paginator) {
    let state_idx = paginator.ensure_fits(measure.height);
    let column_index = paginator.state(state_idx).column_index;
    let fragment = Fragment::Chart(ChartFragment {
        block_id: block.id.clone(),
        x: paginator.get_column_x(column_index),
        y: 0.0,
        width: measure.width,
        height: measure.height,
        pm_start: block.pm_start,
        pm_end: block.pm_end,
        doc_start: block.doc_start,
        doc_end: block.doc_end,
        is_anchored: None,
        z_index: None,
    });
    paginator.add_fragment(fragment, measure.height, 0.0, 0.0);
}

/// Resolves a DrawingML anchor to a page-coordinate origin.
///
/// A simple position is taken verbatim. Otherwise each axis picks a band from
/// its `relativeFrom` — page, margin box, an individual margin strip, or the
/// current column horizontally and the flow region vertically — and then
/// applies either an explicit offset or an alignment within that band. The
/// `insideMargin` and `outsideMargin` bands swap sides with page parity.
fn resolve_object_position(
    position: Option<&ImageRunPosition>,
    width: f64,
    height: f64,
    paginator: &mut Paginator,
) -> (f64, f64) {
    let state_idx = paginator.get_current();
    let flow_y = paginator.state(state_idx).pen_y;
    resolve_object_position_at(position, width, height, paginator, flow_y)
}

fn resolve_object_position_at(
    position: Option<&ImageRunPosition>,
    width: f64,
    height: f64,
    paginator: &mut Paginator,
    flow_y: f64,
) -> (f64, f64) {
    let state_idx = paginator.get_current();
    let state = paginator.state(state_idx);
    let page = &paginator.pages[state.page_index];
    let margins = page.body_anchor_margins.as_ref().unwrap_or(&page.margins);
    let column_x = paginator.get_column_x(state.column_index);
    crate::docx_layout::anchor::resolve_position(
        position,
        width,
        height,
        &crate::docx_layout::anchor::AnchorFrame {
            page_width: page.size.w,
            page_height: page.size.h,
            margin_left: paginator.active_margins().left,
            margin_right: paginator.active_margins().right,
            margin_top: margins.top,
            margin_bottom: margins.bottom,
            flow_x: column_x,
            flow_y,
            flow_width: paginator.column_width(),
            flow_height: state.content_limit - flow_y,
            odd_page: page.number % 2 == 1,
        },
    )
}

/// Places an anchored image at its resolved anchor without moving the pen.
/// `behindDoc` decides whether it paints under or over body content.
fn layout_anchored_image(block: &ImageBlock, measure: &ImageExtent, paginator: &mut Paginator) {
    let anchor = block.anchor.as_ref().expect("anchored image has anchor");

    let (resolved_x, resolved_y) = resolve_object_position(
        anchor.position.as_ref(),
        measure.width,
        measure.height,
        paginator,
    );
    let x = if anchor.position.is_some() {
        resolved_x
    } else {
        anchor.offset_h.unwrap_or(resolved_x)
    };
    let mut y = if anchor.position.is_some() {
        resolved_y
    } else {
        anchor.offset_v.unwrap_or(resolved_y)
    };
    if anchor.allow_overlap == Some(false) {
        let state_idx = paginator.get_current();
        let page_index = paginator.state(state_idx).page_index;
        for existing in &paginator.pages[page_index].fragments {
            let (ex, ey, ew, eh) = match existing {
                Fragment::Paragraph(value) => (value.x, value.y, value.width, value.height),
                Fragment::Table(value) => (value.x, value.y, value.width, value.height),
                Fragment::Image(value) => (value.x, value.y, value.width, value.height),
                Fragment::Shape(value) => (value.x, value.y, value.width, value.height),
                Fragment::Chart(value) => (value.x, value.y, value.width, value.height),
                Fragment::TextBox(value) => (value.x, value.y, value.width, value.height),
                Fragment::Reserved(value) => (value.x, value.y, value.width, value.height),
            };
            if x < ex + ew && x + measure.width > ex && y < ey + eh && y + measure.height > ey {
                y = ey + eh;
            }
        }
    }

    let fragment = Fragment::Image(ImageFragment {
        block_id: block.id.clone(),
        x,
        y,
        width: measure.width,
        height: measure.height,
        pm_start: block.pm_start,
        pm_end: block.pm_end,
        is_anchored: Some(true),
        z_index: Some(if anchor.behind_doc.unwrap_or(false) {
            -1.0
        } else {
            anchor
                .relative_height
                .or_else(|| {
                    anchor
                        .position
                        .as_ref()
                        .and_then(|value| value.relative_height)
                })
                .unwrap_or(1)
                .clamp(1, 2_147_483_647) as f64
        }),
    });

    paginator.push_fragment_direct(fragment);
}

/// Places floating text boxes as overlays and inline text boxes in flow.
fn layout_text_box(block: &TextBoxBlock, measure: &TextBoxExtent, paginator: &mut Paginator) {
    if is_floating_text_box_block(block) {
        let (x, y) = resolve_object_position(
            block.position.as_ref(),
            measure.width,
            measure.height,
            paginator,
        );
        let fragment = Fragment::TextBox(TextBoxFragment {
            block_id: block.id.clone(),
            x,
            y,
            width: measure.width,
            height: measure.height,
            pm_start: block.pm_start,
            pm_end: block.pm_end,
            is_floating: Some(true),
            z_index: Some(if block.wrap_type.as_deref() == Some("behind") {
                -1.0
            } else {
                1.0
            }),
        });
        paginator.push_fragment_direct(fragment);
        return;
    }

    let state_idx = paginator.ensure_fits(measure.height);
    let column_index = paginator.state(state_idx).column_index;

    let fragment = Fragment::TextBox(TextBoxFragment {
        block_id: block.id.clone(),
        x: paginator.get_column_x(column_index),
        y: 0.0, // set by add_fragment
        width: measure.width,
        height: measure.height,
        pm_start: block.pm_start,
        pm_end: block.pm_end,
        is_floating: None,
        z_index: None,
    });

    paginator.add_fragment(fragment, measure.height, 0.0, 0.0);
}

