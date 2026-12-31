// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The anchors in a sheet's drawing that no chart claims (pictures, shapes, connectors, groups
//! and frames without a chart relationship). The model does not hold them, so a save moves them
//! through the sheet's [`SheetAxes`], by the rules chart anchors follow, and an edit a save could
//! not place is refused before it applies.

use crate::xlsx_model::addr::{MAX_COLS, MAX_ROWS};
use crate::xlsx_model::{AnchorCell, AnchorEditAs, ChartAnchor};

use crate::xlsx_parse::ParseError;
use crate::xlsx_parse::axis::SheetAxes;
use crate::xlsx_parse::chart::{
    NS_SPREADSHEET_DRAWING, anchor_geometry, holds_related_chart, is_anchor, sheet_drawings,
};
use crate::xlsx_parse::tree::{Element, Part};

/// One drawing part a source sheet relates to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SheetDrawing {
    pub(crate) part: String,
    /// The anchors no chart claims, in document order; `None` when the part holds markup this
    /// module cannot place, which then refuses every row or column edit on the sheet.
    pub(crate) anchors: Option<Vec<ChartAnchor>>,
    /// Whether another source sheet relates to the same part, so moving it for one sheet would
    /// move it on the other too.
    pub(crate) shared: bool,
}

/// What a row or column edit does to a sheet's drawings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Nothing the drawings hold moves.
    Still,
    /// Some anchor moves, and a save can place it.
    Moves,
    /// A save could not place some anchor where the edit leaves it.
    Refused,
}

/// A row or column insert or delete, in current coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct GridShift {
    pub rows: bool,
    pub at: u32,
    pub count: u32,
    pub inserting: bool,
}

/// The drawings of the sheet stored at `sheet_path` that hold anything a row or column edit
/// could move. A sheet whose relationships cannot be read yields one unreadable entry.
pub(crate) fn sheet_drawing_anchors(
    parts: &[(String, Vec<u8>)],
    sheet_path: &str,
) -> Vec<SheetDrawing> {
    let Ok(drawings) = sheet_drawings(parts, sheet_path) else {
        return vec![SheetDrawing {
            part: crate::xlsx_parse::chart::relationship_part_path(sheet_path),
            anchors: None,
            shared: false,
        }];
    };
    drawings
        .into_iter()
        .map(|(part, bytes)| SheetDrawing {
            anchors: unclaimed_anchors(bytes).ok(),
            part,
            shared: false,
        })
        .filter(|drawing| {
            drawing
                .anchors
                .as_ref()
                .is_none_or(|anchors| !anchors.is_empty())
        })
        .collect()
}

/// Where a save places an anchor no chart claims, authored in source coordinates, once the
/// sheet's rows and columns moved as `axes` records; `None` when a corner would leave the grid.
#[doc(hidden)]
pub fn followed_anchor(anchor: &ChartAnchor, axes: &SheetAxes) -> Option<ChartAnchor> {
    followed(anchor, axes)
}

/// The relationship part of the part at `path`, as a save looks it up.
#[doc(hidden)]
pub fn relationship_part_of(path: &str) -> String {
    crate::xlsx_parse::chart::relationship_part_path(path)
}

/// The drawing parts the sheet at `sheet_path` relates to, from its relationship part's bytes,
/// read the way a save reads them; `None` when the part cannot be read.
#[doc(hidden)]
pub fn sheet_drawing_targets(rels: &[u8], sheet_path: &str) -> Option<Vec<String>> {
    crate::xlsx_parse::chart::sheet_drawing_paths(rels, sheet_path).ok()
}

/// Whether a row or column edit on the sheet at `sheet_path` could have to move or refuse
/// anything its drawings hold, judged from `parts` alone, which must carry the sheet's
/// relationship part (when it has one) and every drawing part it names. A drawing holding only
/// chart frames needs nothing; one holding pictures or shapes, or markup this module cannot
/// read, or a named part missing from `parts`, does.
#[doc(hidden)]
pub fn sheet_drawings_may_move(parts: &[(String, Vec<u8>)], sheet_path: &str) -> bool {
    let rels_path = crate::xlsx_parse::chart::relationship_part_path(sheet_path);
    let Some(rels) = crate::xlsx_parse::xml::find_part(parts, &rels_path) else {
        return false;
    };
    let Some(targets) = sheet_drawing_targets(rels, sheet_path) else {
        return true;
    };
    targets
        .iter()
        .any(|target| crate::xlsx_parse::xml::find_part(parts, target).is_none())
        || !sheet_drawing_anchors(parts, sheet_path).is_empty()
}

/// Every anchor of a drawing part that no chart claims, one per `mc:AlternateContent` wrapper.
/// Any other child of the drawing (or a wrapper [`alternate_anchors`] cannot read) is markup that
/// may name cells, so it makes the part unreadable rather than being left where it was.
fn unclaimed_anchors(bytes: &[u8]) -> Result<Vec<ChartAnchor>, ParseError> {
    let part = Part::decode(bytes)?;
    let root = part.tree()?;
    if !root.is(NS_SPREADSHEET_DRAWING, "wsDr") {
        return Err(ParseError::Malformed(
            "drawing part has no wsDr root".into(),
        ));
    }
    let mut anchors = Vec::new();
    for child in root.child_elements() {
        if child.is(NS_MARKUP_COMPATIBILITY, "AlternateContent") {
            let branches = alternate_anchors(child)?;
            anchors.push(anchor_geometry(branches[0])?);
            continue;
        }
        if !is_anchor(&child) {
            return Err(ParseError::UnsupportedEdit(format!(
                "drawing holds {} beside its anchors",
                child.local_name()
            )));
        }
        if !holds_related_chart(child) {
            anchors.push(anchor_geometry(child)?);
        }
    }
    Ok(anchors)
}

pub(crate) const NS_MARKUP_COMPATIBILITY: &str =
    "http://schemas.openxmlformats.org/markup-compatibility/2006";

/// The anchor in each branch of an `mc:AlternateContent` wrapper, when every branch is an
/// `mc:Choice` or `mc:Fallback` holding exactly one anchor and nothing else, and all of them sit
/// on the same cells. A consumer reads one branch, so a save moves every branch alike and they
/// stay one drawing; anything else is refused. A chart inside a branch is not one the model
/// reads, so it moves here too.
pub(crate) fn alternate_anchors(wrapper: &Element) -> Result<Vec<&Element>, ParseError> {
    let unsupported = |what: &str| {
        Err(ParseError::UnsupportedEdit(format!(
            "an alternate-content drawing {what}"
        )))
    };
    let mut anchors = Vec::new();
    let mut placed: Option<ChartAnchor> = None;
    for branch in wrapper.child_elements() {
        if !(branch.is(NS_MARKUP_COMPATIBILITY, "Choice")
            || branch.is(NS_MARKUP_COMPATIBILITY, "Fallback"))
        {
            return unsupported("holds something besides its branches");
        }
        let mut children = branch.child_elements();
        let (Some(anchor), None) = (children.next(), children.next()) else {
            return unsupported("branch does not hold exactly one anchor");
        };
        if !is_anchor(&anchor) {
            return unsupported("branch holds something besides an anchor");
        }
        let geometry = anchor_geometry(anchor)?;
        match placed {
            None => placed = Some(geometry),
            Some(first) if first == geometry => {}
            Some(_) => return unsupported("places its branches on different cells"),
        }
        anchors.push(anchor);
    }
    if anchors.is_empty() {
        return unsupported("has no branch");
    }
    Ok(anchors)
}

/// Where `anchor`, authored in source coordinates, sits once the sheet's rows and columns moved
/// as `axes` records: a corner on a deleted row or column moves to the deletion point, a one-cell
/// mode keeps the size of a two-cell anchor, and an anchor that does not move with cells stays.
/// `None` when a corner would leave the grid.
pub(crate) fn followed(anchor: &ChartAnchor, axes: &SheetAxes) -> Option<ChartAnchor> {
    let cell = |cell: AnchorCell| {
        Some(AnchorCell {
            col: axes.cols.current_at_or_after(cell.col)?,
            row: axes.rows.current_at_or_after(cell.row)?,
            ..cell
        })
    };
    Some(match *anchor {
        ChartAnchor::Absolute { .. }
        | ChartAnchor::TwoCell {
            edit_as: AnchorEditAs::Absolute,
            ..
        } => *anchor,
        ChartAnchor::OneCell { from, extent } => ChartAnchor::OneCell {
            from: cell(from)?,
            extent,
        },
        ChartAnchor::TwoCell {
            from,
            to,
            edit_as: AnchorEditAs::TwoCell,
        } => ChartAnchor::TwoCell {
            from: cell(from)?,
            to: cell(to)?,
            edit_as: AnchorEditAs::TwoCell,
        },
        ChartAnchor::TwoCell {
            from,
            to,
            edit_as: AnchorEditAs::OneCell,
        } => {
            let moved = cell(from)?;
            ChartAnchor::TwoCell {
                from: moved,
                to: AnchorCell {
                    col: translate(to.col, from.col, moved.col, MAX_COLS)?,
                    row: translate(to.row, from.row, moved.row, MAX_ROWS)?,
                    ..to
                },
                edit_as: AnchorEditAs::OneCell,
            }
        }
    })
}

fn translate(index: u32, from: u32, moved: u32, limit: u32) -> Option<u32> {
    let target = i64::from(index) + i64::from(moved) - i64::from(from);
    (0..i64::from(limit))
        .contains(&target)
        .then_some(target as u32)
}

/// The anchor's place after one grid edit, by the rules chart anchors follow one op at a time:
/// an index at or after an insert moves along, an index inside a delete moves to its start, and
/// one after it moves back. `None` when an insert would push a corner off the grid.
fn shifted(anchor: &ChartAnchor, shift: GridShift) -> Option<ChartAnchor> {
    let limit = if shift.rows { MAX_ROWS } else { MAX_COLS };
    let index = |index: u32| {
        if shift.inserting {
            if index >= shift.at {
                index
                    .checked_add(shift.count)
                    .filter(|moved| *moved < limit)
            } else {
                Some(index)
            }
        } else if index >= shift.at.saturating_add(shift.count) {
            Some(index - shift.count)
        } else {
            Some(index.min(shift.at))
        }
    };
    let cell = |cell: AnchorCell| {
        let mut moved = cell;
        if shift.rows {
            moved.row = index(cell.row)?;
        } else {
            moved.col = index(cell.col)?;
        }
        Some(moved)
    };
    Some(match *anchor {
        ChartAnchor::Absolute { .. }
        | ChartAnchor::TwoCell {
            edit_as: AnchorEditAs::Absolute,
            ..
        } => *anchor,
        ChartAnchor::OneCell { from, extent } => ChartAnchor::OneCell {
            from: cell(from)?,
            extent,
        },
        ChartAnchor::TwoCell {
            from,
            to,
            edit_as: AnchorEditAs::TwoCell,
        } => ChartAnchor::TwoCell {
            from: cell(from)?,
            to: cell(to)?,
            edit_as: AnchorEditAs::TwoCell,
        },
        ChartAnchor::TwoCell {
            from,
            to,
            edit_as: AnchorEditAs::OneCell,
        } => {
            let moved = cell(from)?;
            ChartAnchor::TwoCell {
                from: moved,
                to: AnchorCell {
                    col: translate(to.col, from.col, moved.col, MAX_COLS)?,
                    row: translate(to.row, from.row, moved.row, MAX_ROWS)?,
                    ..to
                },
                edit_as: AnchorEditAs::OneCell,
            }
        }
    })
}

/// What `shift` does to `drawing` on a sheet whose source rows and columns sit where `axes` says.
/// Refused: a part that cannot be read, or that another sheet shares; a sheet without axes; a
/// cell anchor that does not move with cells, at or after the edit; an object wholly inside
/// deleted rows or columns, or a one-cell anchor whose cell is deleted; a corner pushed off the
/// grid; and an edit after which the save, mapping source corners through the composed axes,
/// would place an anchor anywhere but where the op-by-op rules put it. That last check keeps
/// every accepted sequence of edits saving exactly as the op-by-op rules move it.
pub(crate) fn verdict(
    drawing: &SheetDrawing,
    axes: Option<&SheetAxes>,
    shift: GridShift,
) -> Verdict {
    let (Some(anchors), Some(axes), false) = (&drawing.anchors, axes, drawing.shared) else {
        return Verdict::Refused;
    };
    let mut after = axes.clone();
    let map = if shift.rows {
        &mut after.rows
    } else {
        &mut after.cols
    };
    if shift.inserting {
        map.insert(shift.at, shift.count);
    } else {
        map.delete(shift.at, shift.count);
    }
    let mut verdict = Verdict::Still;
    for anchor in anchors {
        let Some(current) = followed(anchor, axes) else {
            return Verdict::Refused;
        };
        if refused(&current, shift) {
            return Verdict::Refused;
        }
        let Some(moved) = shifted(&current, shift) else {
            return Verdict::Refused;
        };
        if followed(anchor, &after) != Some(moved) {
            return Verdict::Refused;
        }
        if moved != current {
            verdict = Verdict::Moves;
        }
    }
    verdict
}

fn refused(current: &ChartAnchor, shift: GridShift) -> bool {
    let index = |cell: AnchorCell| if shift.rows { cell.row } else { cell.col };
    let deleted = |cell: AnchorCell| {
        !shift.inserting && index(cell) >= shift.at && index(cell) - shift.at < shift.count
    };
    match *current {
        ChartAnchor::Absolute { .. } => false,
        ChartAnchor::OneCell { from, .. } => deleted(from),
        ChartAnchor::TwoCell {
            from,
            to,
            edit_as: AnchorEditAs::Absolute,
        } => index(from) >= shift.at || index(to) >= shift.at,
        ChartAnchor::TwoCell { from, to, .. } => deleted(from) && deleted(to),
    }
}

