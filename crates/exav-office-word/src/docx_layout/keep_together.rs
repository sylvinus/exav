// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Keep-with-next grouping (`w:keepNext`, ECMA-376 §17.3.1.15).
//!
//! Spacing follows the shared paragraph-spacing helpers used by placement.

use std::collections::{BTreeMap, BTreeSet};

use crate::docx_layout::line_fit::{slice_fit_height, trailing_leading};
use crate::docx_layout::measure_blocks::measured_section_break_marks;
use crate::docx_layout::paragraph_spacing::{get_spacing_after, get_spacing_before};
use crate::docx_layout::table_row_break::{RowBreaks, first_table_fragment_height};
use crate::docx_layout::types::{
    BlockExtent, LayoutBlock, MeasuredBlock, ParagraphBlock, ParagraphExtent, TableBlock,
    TableExtent,
};

/// Lines below which widow/orphan control forbids every internal break, since
/// each side of one needs two lines.
const WIDOW_CONTROL_MIN_LINES: usize = 2;

/// A maximal keep-with-next run and its follower.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepWithNextGroup {
    /// Index of the run's leading paragraph.
    pub head_index: usize,
    /// Index of the run's final keep-with-next paragraph.
    pub tail_index: usize,
    /// Every block index that belongs to the run, in order.
    pub members: Vec<usize>,
    /// Index of the following flow block whose first unbreakable slice is the
    /// keep witness, or `None` at a forced/section break or EOF.
    pub follower: Option<usize>,
}

#[cfg(any())]
std::thread_local! {
    pub(crate) static KEEP_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static KEEP_REFERENCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct KeepMember {
    before: f64,
    after: f64,
    trailing: f64,
    leading: f64,
    leading_tail: f64,
    tail: f64,
    continuation: f64,
    next_split: usize,
    next_nonzero: usize,
    nonnegative_suffix: bool,
}

pub(crate) struct KeepRun<'a> {
    group: &'a KeepWithNextGroup,
    members: Vec<KeepMember>,
    position: usize,
}

impl<'a> KeepRun<'a> {
    pub(crate) fn new(
        group: &'a KeepWithNextGroup,
        measured: &[MeasuredBlock],
    ) -> Result<Self, crate::docx_layout::LayoutError> {
        let mut members: Vec<KeepMember> = Vec::with_capacity(group.members.len());
        let mut splits = Vec::with_capacity(group.members.len());
        for &index in &group.members {
            #[cfg(any())]
            KEEP_WORK.with(|work| work.set(work.get() + 1));
            let (LayoutBlock::Paragraph(block), BlockExtent::Paragraph(measure)) =
                (&measured[index].block, &measured[index].measure)
            else {
                return Err(crate::docx_layout::LayoutError::Invalid(
                    "layoutParagraph: expected paragraph measure".into(),
                ));
            };
            let before = get_spacing_before(block);
            let after = get_spacing_after(block);
            let trailing = paragraph_min_trailing_slice(block, measure);
            let owed = members.last().map_or(0.0, |member| member.after);
            members.push(KeepMember {
                before,
                after,
                trailing,
                leading: paragraph_min_leading_slice(block, measure),
                leading_tail: leading_slice_tail(block, measure),
                tail: measure
                    .lines
                    .last()
                    .map_or(0.0, |line| trailing_leading(block, line)),
                continuation: before.max(owed) + trailing,
                next_split: group.members.len(),
                next_nonzero: group.members.len(),
                nonnegative_suffix: false,
            });
            splits.push(paragraph_can_split(block, measure));
        }
        let mut next_split = members.len();
        let mut next_nonzero = members.len();
        let mut nonnegative_suffix = true;
        for position in (0..members.len()).rev() {
            #[cfg(any())]
            KEEP_WORK.with(|work| work.set(work.get() + 1));
            let member = &mut members[position];
            member.next_split = next_split;
            member.next_nonzero = next_nonzero;
            if position + 1 == next_split {
                nonnegative_suffix = true;
            }
            member.nonnegative_suffix = nonnegative_suffix;
            nonnegative_suffix &= member.continuation.is_finite() && member.continuation >= 0.0;
            if member.continuation != 0.0 {
                next_nonzero = position;
            }
            if splits[position] {
                next_split = position;
            }
        }
        Ok(Self {
            group,
            members,
            position: 0,
        })
    }

    pub(crate) fn head_index(&self) -> usize {
        self.group.head_index
    }

    pub(crate) fn starting_at(&mut self, index: usize) {
        while self.group.members[self.position] < index {
            #[cfg(any())]
            KEEP_WORK.with(|work| work.set(work.get() + 1));
            self.position += 1;
        }
    }

    pub(crate) fn heights(
        &self,
        measured: &[MeasuredBlock],
        leading: impl Fn(f64) -> f64,
        deferred: f64,
        capacity: f64,
        split_first_row: bool,
        every_cell_starts: bool,
        lead_skip: f64,
        fresh_lead_skip: f64,
    ) -> Option<(f64, f64, f64)> {
        let start = self.position;
        let end = self.members[start].next_split;
        let follower = if end < self.members.len() {
            Some(self.group.members[end])
        } else {
            self.group.follower
        };
        let owed = self.members[end - 1].after;
        let witness = if end < self.members.len() {
            Some((
                self.members[end].before.max(owed) + self.members[end].leading,
                self.members[end].leading_tail,
            ))
        } else {
            follower_contribution(
                follower.and_then(|index| measured.get(index)),
                owed,
                capacity,
                split_first_row,
                every_cell_starts,
            )
        };
        let terminal_leading = witness.map_or(self.members[end - 1].tail, |(_, tail)| tail);
        #[cfg(any())]
        if KEEP_REFERENCE.with(|reference| reference.get()) {
            let index = self.group.members[start];
            let end = self.group.members.iter().copied().find(|&member| {
                KEEP_WORK.with(|work| work.set(work.get() + 1));
                member > index
                    && matches!(
                        (&measured[member].block, &measured[member].measure),
                        (LayoutBlock::Paragraph(block), BlockExtent::Paragraph(measure))
                            if paragraph_can_split(block, measure)
                    )
            });
            let members: Vec<_> = self
                .group
                .members
                .iter()
                .copied()
                .filter(|&member| {
                    KEEP_WORK.with(|work| work.set(work.get() + 1));
                    member >= index && end.is_none_or(|end| member < end)
                })
                .collect();
            let group = KeepWithNextGroup {
                head_index: index,
                tail_index: members.last().copied().unwrap_or(index),
                members,
                follower: end.or(self.group.follower),
            };
            let current = measure_keep_with_next_group_witnessing(
                &group,
                measured,
                leading,
                deferred,
                capacity,
                split_first_row,
                every_cell_starts,
            ) - lead_skip;
            let fresh = measure_keep_with_next_group_witnessing(
                &group,
                measured,
                |_| 0.0,
                0.0,
                capacity,
                split_first_row,
                every_cell_starts,
            ) - fresh_lead_skip;
            return Some((current, fresh, terminal_leading));
        }
        let head = &self.members[start];
        let measure = |first: f64, stop: bool| {
            let mut budget = 0.0;
            let mut position = start;
            while position < end {
                #[cfg(any())]
                KEEP_WORK.with(|work| work.set(work.get() + 1));
                let member = &self.members[position];
                budget += if position == start {
                    first
                } else {
                    member.continuation
                };
                if stop
                    && member.nonnegative_suffix
                    && witness.is_none_or(|(height, _)| height.is_finite() && height >= 0.0)
                    && budget - fresh_lead_skip - terminal_leading > capacity
                {
                    return None;
                }
                position = if budget.is_finite() {
                    member.next_nonzero.min(end)
                } else {
                    position + 1
                };
            }
            Some(witness.map_or(budget - terminal_leading, |(height, _)| budget + height))
        };
        let fresh = measure(0.0 + head.trailing, true)? - fresh_lead_skip;
        if fresh > capacity {
            return None;
        }
        let current =
            measure(leading(head.before).max(deferred) + head.trailing, false)? - lead_skip;
        Some((current, fresh, terminal_leading))
    }
}

/// The two indexes placement needs: groups by head block, and every non-head
/// member so the walk does not re-evaluate them. Both iterate in ascending
/// block order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeepWithNextScan {
    /// Groups keyed by their leading block index.
    pub groups_by_head: BTreeMap<usize, KeepWithNextGroup>,
    /// Block indices that belong to a group but are not its head.
    pub interior_members: BTreeSet<usize>,
}

// true only for a paragraph block carrying a truthy keepNext flag
fn is_bound_paragraph(block: &LayoutBlock) -> bool {
    match block {
        LayoutBlock::Paragraph(p) => p.attrs.as_ref().and_then(|a| a.keep_next).unwrap_or(false),
        _ => false,
    }
}

pub(crate) fn analyze_keep_with_next_with_marks(
    measured: &[MeasuredBlock],
    section_marks: &[bool],
) -> KeepWithNextScan {
    let mut groups_by_head: BTreeMap<usize, KeepWithNextGroup> = BTreeMap::new();
    let mut interior_members: BTreeSet<usize> = BTreeSet::new();

    let mut cursor = 0usize;
    while cursor < measured.len() {
        if section_marks[cursor] || !is_bound_paragraph(&measured[cursor].block) {
            cursor += 1;
            continue;
        }

        let mut members: Vec<usize> = vec![cursor];
        let mut tail_index = cursor;
        let mut probe = cursor + 1;
        while probe < measured.len()
            && !section_marks[probe]
            && is_bound_paragraph(&measured[probe].block)
            && !paragraph_breaks_before(&measured[probe].block)
        {
            members.push(probe);
            tail_index = probe;
            probe += 1;
        }

        // A keep chain binds to the first unbreakable slice of any following
        // supported flow object. Forced/section breaks terminate it.
        let after_tail = tail_index + 1;
        let follower = if after_tail < measured.len()
            && !section_marks[after_tail]
            && !paragraph_breaks_before(&measured[after_tail].block)
            && match &measured[after_tail].block {
                LayoutBlock::Paragraph(_)
                | LayoutBlock::Table(_)
                | LayoutBlock::Image(_)
                | LayoutBlock::Shape(_)
                | LayoutBlock::Chart(_)
                | LayoutBlock::TextBox(_) => true,
                LayoutBlock::Reserved(reserved) => !crate::docx_layout::endnote_flow::is_flowed(reserved),
                _ => false,
            } {
            Some(after_tail)
        } else {
            None
        };

        for k in 1..members.len() {
            interior_members.insert(members[k]);
        }
        groups_by_head.insert(
            cursor,
            KeepWithNextGroup {
                head_index: cursor,
                tail_index,
                members,
                follower,
            },
        );

        cursor = tail_index + 1;
    }

    KeepWithNextScan {
        groups_by_head,
        interior_members,
    }
}

/// Whether widow/orphan control governs this paragraph: `w:widowControl`
/// (ECMA-376 §17.3.1.44) defaults on, and one line has nothing to protect.
pub fn paragraph_widow_control(block: &ParagraphBlock, measure: &ParagraphExtent) -> bool {
    measure.lines.len() >= WIDOW_CONTROL_MIN_LINES
        && block
            .attrs
            .as_ref()
            .and_then(|attrs| attrs.widow_control)
            .unwrap_or(true)
}

/// Whether a paragraph refuses every internal page break: `w:keepLines`, or
/// widow/orphan control on a paragraph too short to leave two lines on both
/// sides of one.
pub fn paragraph_is_unbreakable(block: &ParagraphBlock, measure: &ParagraphExtent) -> bool {
    block
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.keep_lines)
        .unwrap_or(false)
        || (paragraph_widow_control(block, measure)
            && measure.lines.len() < 2 * WIDOW_CONTROL_MIN_LINES)
}

pub(crate) fn paragraph_can_split(block: &ParagraphBlock, measure: &ParagraphExtent) -> bool {
    measure.lines.len() > 1 && !paragraph_is_unbreakable(block, measure)
}

/// Height (px) of the shortest leading slice a paragraph may legally place:
/// every line when it refuses to split, two under widow/orphan control, else
/// one. Placement and the keepNext witness both read this so they cannot
/// disagree about how much of a follower must come along.
pub fn paragraph_min_leading_slice(block: &ParagraphBlock, measure: &ParagraphExtent) -> f64 {
    slice_fit_height(block, &measure.lines[..minimum_slice_lines(block, measure)])
}

fn minimum_slice_lines(block: &ParagraphBlock, measure: &ParagraphExtent) -> usize {
    if paragraph_is_unbreakable(block, measure) {
        measure.lines.len()
    } else if paragraph_widow_control(block, measure) {
        WIDOW_CONTROL_MIN_LINES
    } else {
        measure.lines.len().min(1)
    }
}

fn leading_slice_tail(block: &ParagraphBlock, measure: &ParagraphExtent) -> f64 {
    measure.lines[..minimum_slice_lines(block, measure)]
        .last()
        .map_or(0.0, |line| trailing_leading(block, line))
}

pub(crate) fn paragraph_min_trailing_slice(
    block: &ParagraphBlock,
    measure: &ParagraphExtent,
) -> f64 {
    let lines = if paragraph_is_unbreakable(block, measure) {
        measure.lines.len()
    } else if paragraph_widow_control(block, measure) {
        WIDOW_CONTROL_MIN_LINES
    } else {
        1
    };
    measure
        .lines
        .iter()
        .rev()
        .take(lines)
        .map(|line| line.line_height + line.float_skip_before.unwrap_or(0.0))
        .sum()
}

fn follower_contribution(
    follower: Option<&MeasuredBlock>,
    owed: f64,
    capacity: f64,
    split_first_row: bool,
    every_cell_starts: bool,
) -> Option<(f64, f64)> {
    let witness = match follower.map(|mb| &mb.measure) {
        Some(BlockExtent::Paragraph(p)) if !p.lines.is_empty() => {
            match follower.map(|mb| &mb.block) {
                Some(LayoutBlock::Paragraph(block)) => paragraph_min_leading_slice(block, p),
                _ => p.lines[0].line_height,
            }
        }
        Some(BlockExtent::Table(table)) => match follower.map(|mb| &mb.block) {
            Some(LayoutBlock::Table(block)) => {
                table_leading_slice(block, table, capacity, split_first_row, every_cell_starts)
            }
            _ => 0.0,
        },
        Some(BlockExtent::Image(image)) => image.height,
        Some(BlockExtent::TextBox(text_box)) => text_box.height,
        _ => 0.0,
    };
    match follower.map(|mb| &mb.block) {
        Some(LayoutBlock::Paragraph(block)) => {
            let tail = match follower.map(|mb| &mb.measure) {
                Some(BlockExtent::Paragraph(measure)) => leading_slice_tail(block, measure),
                _ => 0.0,
            };
            Some((get_spacing_before(block).max(owed) + witness, tail))
        }
        _ if witness > 0.0 => Some((owed + witness, 0.0)),
        _ => None,
    }
}

/// Height (px) of the shortest first fragment placement gives a table: its
/// header band and first body slice (its first line when the paragraph rules
/// leave that row no break in the room under the band), or the smallest slice
/// of a headerless table's first row (the whole row when it cannot split, or
/// when `!split_first_row` and the row fits `capacity`), extended to the end
/// of any keep-with-next row chain starting in them that fits `capacity` along
/// with the rows above it. A floating table keeps its line slice, as it is not
/// placed in the flow.
/// Per-cell witnesses are used only when `split_first_row` (no float bands).
fn table_leading_slice(
    block: &TableBlock,
    measure: &TableExtent,
    capacity: f64,
    split_first_row: bool,
    every_cell_starts: bool,
) -> f64 {
    let breaks = RowBreaks::new(block, measure);
    breaks.set_every_cell_starts(every_cell_starts);
    if block.floating.is_some() {
        return first_table_fragment_height(block, measure, breaks.lines());
    }
    let mut first = first_table_fragment_height(block, measure, &breaks.kept);
    let headers = block
        .rows
        .iter()
        .take_while(|row| row.is_header.unwrap_or(false))
        .count();
    let oversized_first_row = measure
        .rows
        .first()
        .is_some_and(|row| row.height > capacity)
        && !block
            .rows
            .first()
            .is_some_and(|row| row.cant_split.unwrap_or(false) || row.is_exact_height());
    if headers == 0 && !measure.rows.is_empty() && (split_first_row || oversized_first_row) {
        first = breaks.fresh_slice(0, 0.0, capacity);
        if split_first_row {
            first = first.min(breaks.first_cell_slice(0, 0.0, capacity).unwrap_or(first));
        }
    } else if headers > 0
        && headers < measure.rows.len()
        && !block
            .rows
            .get(headers)
            .is_some_and(|row| row.cant_split.unwrap_or(false))
    {
        let band: f64 = measure.rows[..headers].iter().map(|row| row.height).sum();
        let body = if band <= capacity {
            capacity - band
        } else {
            capacity
        };
        if breaks.kept_oversized(headers, 0.0, body) {
            first = band + breaks.fresh_slice(headers, 0.0, body);
        }
        if split_first_row
            && band <= capacity
            && let Some(slice) = breaks.first_cell_slice(headers, 0.0, body)
        {
            first = first.min(band + slice);
        }
    }
    let band: f64 = measure
        .rows
        .iter()
        .take(headers)
        .map(|row| row.height)
        .sum();
    let mut top = 0.0;
    let mut slice = first;
    for (row, keep) in measure
        .rows
        .iter()
        .zip(crate::docx_layout::hooks::row_keep_chains(block, measure))
        .take(headers + 1)
    {
        let keep = crate::docx_layout::hooks::row_keep_height(
            keep,
            block,
            measure,
            &breaks,
            capacity,
            headers,
            if headers > 0 && band <= capacity {
                capacity - band
            } else {
                capacity
            },
            !split_first_row,
        );
        if keep > 0.0 && top + keep <= capacity {
            slice = slice.max(top + keep);
        }
        top += row.height;
    }
    slice
}

/// Whether a paragraph forbids splitting its own lines across a page (keepLines).
#[allow(dead_code)]
pub fn paragraph_keeps_lines(block: &LayoutBlock) -> bool {
    match block {
        LayoutBlock::Paragraph(p) => p.attrs.as_ref().and_then(|a| a.keep_lines) == Some(true),
        _ => false,
    }
}

/// Whether a paragraph must begin on a fresh page, and whether that is
/// because a hard `w:br w:type="page"` run opens it rather than
/// `w:pageBreakBefore`.
pub fn paragraph_breaks_before_run(block: &LayoutBlock) -> (bool, bool) {
    match block {
        LayoutBlock::Paragraph(p) => {
            let attrs = p.attrs.as_ref();
            (
                attrs.and_then(|a| a.page_break_before) == Some(true),
                attrs.and_then(|a| a.page_break_before_run) == Some(true),
            )
        }
        _ => (false, false),
    }
}

/// Whether a paragraph must begin on a fresh page, however it asked.
pub fn paragraph_breaks_before(block: &LayoutBlock) -> bool {
    let (property, run) = paragraph_breaks_before_run(block);
    property || run
}

