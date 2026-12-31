// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::ops::Range;

use exav_render_ooxml::shim::quick_xml::events::{BytesStart, Event};
use exav_render_ooxml::shim::quick_xml::{Reader, Writer};
use crate::xlsx_model::addr::{MAX_COLS, MAX_ROWS};
use crate::xlsx_model::{CellRange, CellRef};

use crate::xlsx_parse::axis::{AxisMap, SheetAxes};
use crate::xlsx_parse::formula::{Reference, ReferenceStatus, classify_references, sheet_name};
use crate::xlsx_parse::package::attributes;
use crate::xlsx_parse::xml::{attr, resolve_entity, xml_err};
use crate::xlsx_parse::{MAX_DEPTH, ParseError};

pub(super) fn unchanged_with_defined_names(
    source: &[u8],
    axes: Option<&SheetAxes>,
    sheet_axes: &[(&str, Option<&SheetAxes>)],
    axes_changed: bool,
    defined_names: Option<&[&str]>,
) -> bool {
    (axes.is_none_or(SheetAxes::is_identity) && !axes_changed)
        || inspect(source, axes, sheet_axes, defined_names).unwrap_or(false)
}

fn fixed(axis: &AxisMap, range: Range<u32>) -> bool {
    range.is_empty() || axis.current_ranges_bounded(range.clone()) == [range]
}

fn references(value: &str, axes: &SheetAxes) -> bool {
    let mut ranges = value.split_whitespace().peekable();
    ranges.peek().is_some()
        && ranges.all(|value| {
            CellRange::parse_a1(value).is_ok_and(|range| {
                fixed(&axes.rows, range.start.row..range.end.row + 1)
                    && fixed(&axes.cols, range.start.col..range.end.col + 1)
            })
        })
}

fn row_index(element: &BytesStart<'_>, current: Option<u32>) -> Result<Option<u32>, ParseError> {
    Ok(match attr(element, b"r")? {
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|index| (1..=MAX_ROWS).contains(index))
            .map(|index| index - 1),
        None => Some(current.map_or(0, |row| row + 1)),
    })
}

pub(super) fn formula(
    value: &str,
    axes: Option<&SheetAxes>,
    sheet_axes: &[(&str, Option<&SheetAxes>)],
    defined_names: Option<&[&str]>,
) -> ReferenceStatus {
    classify_references(value, defined_names, |sheet, reference| {
        let axes = match sheet {
            None => axes,
            Some(name) => {
                let name = sheet_name(name);
                let mut candidates = sheet_axes
                    .iter()
                    .filter(|(sheet, _)| sheet.eq_ignore_ascii_case(&name));
                let axes = candidates.next().and_then(|(_, axes)| *axes);
                if candidates.next().is_some() {
                    return ReferenceStatus::Unresolvable;
                }
                axes
            }
        };
        let Some(axes) = axes else {
            return ReferenceStatus::Unresolvable;
        };
        let fixed = match reference {
            Reference::Cells(range) => {
                fixed(&axes.rows, range.start.row..range.end.row + 1)
                    && fixed(&axes.cols, range.start.col..range.end.col + 1)
            }
            Reference::Rows(range) => fixed(&axes.rows, range),
            Reference::Columns(range) => fixed(&axes.cols, range),
        };
        if fixed {
            ReferenceStatus::Unmoved
        } else {
            ReferenceStatus::Moved
        }
    })
}

fn text_coordinates(name: &[u8], value: &str, axes: &SheetAxes) -> bool {
    match name {
        b"row" => value
            .trim()
            .parse::<u32>()
            .is_ok_and(|index| axes.rows.current(index) == Some(index)),
        b"col" => value
            .trim()
            .parse::<u32>()
            .is_ok_and(|index| axes.cols.current(index) == Some(index)),
        _ => references(value, axes),
    }
}

fn inspect(
    source: &[u8],
    axes: Option<&SheetAxes>,
    sheet_axes: &[(&str, Option<&SheetAxes>)],
    defined_names: Option<&[&str]>,
) -> Result<bool, ParseError> {
    let formula_axes = axes;
    let identity = SheetAxes::default();
    let axes = axes.unwrap_or(&identity);
    let mut reader = Reader::from_reader(source);
    reader.config_mut().expand_empty_elements = true;
    let mut parents: Vec<Vec<u8>> = Vec::new();
    let mut row = None;
    let mut col = 0;
    let mut positioned_text: Option<(Vec<u8>, String)> = None;
    loop {
        let event = reader.read_event().map_err(xml_err)?;
        match event {
            Event::Start(ref element) | Event::Empty(ref element) => {
                if positioned_text.is_some() {
                    return Ok(false);
                }
                let name = element.local_name();
                let name = name.as_ref();
                let parent = parents.last().map(Vec::as_slice);
                let source_row = name == b"row" && parent == Some(b"sheetData".as_slice());
                let source_cell = name == b"c" && parent == Some(b"row".as_slice());
                if source_row {
                    let Some(index) = row_index(element, row)? else {
                        return Ok(false);
                    };
                    row = Some(index);
                    col = 0;
                    if axes.rows.current(index) != Some(index) {
                        return Ok(false);
                    }
                }
                if source_cell {
                    let at = match attr(element, b"r")? {
                        Some(value) => CellRef::parse_a1(&value).ok(),
                        None => Some(CellRef::new(row.unwrap_or(0), col)),
                    };
                    let Some(at) = at else {
                        return Ok(false);
                    };
                    col = at.col;
                    if axes.rows.current(at.row) != Some(at.row)
                        || axes.cols.current(at.col) != Some(at.col)
                    {
                        return Ok(false);
                    }
                }
                if name == b"col" && parent == Some(b"cols".as_slice()) {
                    let min = attr(element, b"min")?.and_then(|v| v.parse::<u32>().ok());
                    let max = attr(element, b"max")?.and_then(|v| v.parse::<u32>().ok());
                    let (Some(min), Some(max)) = (min, max) else {
                        return Ok(false);
                    };
                    if min == 0 || min > max || max > MAX_COLS || !fixed(&axes.cols, min - 1..max) {
                        return Ok(false);
                    }
                }
                if name == b"brk" && matches!(parent, Some(b"rowBreaks" | b"colBreaks")) {
                    let axis = match parent {
                        Some(b"rowBreaks") => &axes.cols,
                        Some(b"colBreaks") => &axes.rows,
                        _ => return Ok(false),
                    };
                    let min = attr(element, b"min")?.map_or(Some(0), |v| v.parse::<u32>().ok());
                    let limit = if parent == Some(b"rowBreaks".as_slice()) {
                        MAX_COLS
                    } else {
                        MAX_ROWS
                    };
                    let max =
                        attr(element, b"max")?.map_or(Some(limit - 1), |v| v.parse::<u32>().ok());
                    let (Some(min), Some(max)) = (min, max) else {
                        return Ok(false);
                    };
                    let Some(end) = max.checked_add(1).filter(|_| min <= max) else {
                        return Ok(false);
                    };
                    if !fixed(axis, min..end) {
                        return Ok(false);
                    }
                }
                for attribute in attributes(element)? {
                    if attribute.name == "xmlns" || attribute.name.starts_with("xmlns:") {
                        continue;
                    }
                    let key = attribute.name.rsplit(':').next().unwrap_or_default();
                    let value = attribute.value.as_str();
                    let stable = match (name, key) {
                        (b"row" | b"c", "r") if source_row || source_cell => true,
                        (b"row", "r") => row_index(element, None)?
                            .is_some_and(|index| axes.rows.current(index) == Some(index)),
                        (b"c", "r") => references(value, axes),
                        (
                            b"dimension" | b"mergeCell" | b"hyperlink" | b"autoFilter"
                            | b"sortState" | b"sortCondition" | b"f",
                            "ref",
                        )
                        | (b"f", "r1" | "r2")
                        | (b"selection", "activeCell" | "sqref")
                        | (b"pane" | b"sheetView", "topLeftCell")
                        | (
                            b"dataValidation"
                            | b"conditionalFormatting"
                            | b"protectedRange"
                            | b"ignoredError",
                            "sqref",
                        )
                        | (b"cellWatch" | b"inputCells", "r") => references(value, axes),
                        (b"row", "spans") if source_row => value.split_whitespace().all(|span| {
                            let Some((min, max)) = span.split_once(':') else {
                                return false;
                            };
                            let (Ok(min), Ok(max)) = (min.parse::<u32>(), max.parse::<u32>())
                            else {
                                return false;
                            };
                            min > 0
                                && min <= max
                                && max <= MAX_COLS
                                && fixed(&axes.cols, min - 1..max)
                        }),
                        (b"pane", "xSplit" | "ySplit") => {
                            let frozen = attr(element, b"state")?
                                .is_some_and(|state| state == "frozen" || state == "frozenSplit");
                            !frozen
                                || value.parse::<f64>().is_ok_and(|end| {
                                    let (axis, limit) = if key == "xSplit" {
                                        (&axes.cols, MAX_COLS)
                                    } else {
                                        (&axes.rows, MAX_ROWS)
                                    };
                                    end.is_finite()
                                        && end >= 0.0
                                        && end.fract() == 0.0
                                        && end <= f64::from(limit)
                                        && (end == 0.0
                                            || fixed(axis, 0..(end as u32 + 1).min(limit)))
                                })
                        }
                        (b"brk", "id" | "min" | "max")
                            if matches!(parent, Some(b"rowBreaks" | b"colBreaks")) =>
                        {
                            let axis = match (parent, key) {
                                (Some(b"rowBreaks"), "id")
                                | (Some(b"colBreaks"), "min" | "max") => &axes.rows,
                                (Some(b"colBreaks"), "id")
                                | (Some(b"rowBreaks"), "min" | "max") => &axes.cols,
                                _ => return Ok(false),
                            };
                            value
                                .parse::<u32>()
                                .is_ok_and(|index| axis.current(index) == Some(index))
                        }
                        _ => true,
                    };
                    if !stable {
                        return Ok(false);
                    }
                }
                if matches!(event, Event::Start(_)) {
                    if parents.iter().any(|parent| parent == b"extLst")
                        && (matches!(name, b"sqref" | b"ref" | b"f")
                            || (matches!(name, b"row" | b"col")
                                && matches!(parent, Some(b"anchor" | b"from" | b"to"))))
                    {
                        positioned_text = Some((name.to_vec(), String::new()));
                    }
                    parents.push(name.to_vec());
                    if parents.len() > MAX_DEPTH {
                        return Err(ParseError::DepthExceeded);
                    }
                }
            }
            Event::Text(text) => {
                if let Some((_, value)) = &mut positioned_text {
                    value.push_str(&text.xml10_content().map_err(xml_err)?);
                }
            }
            Event::CData(text) => {
                if let Some((_, value)) = &mut positioned_text {
                    value.push_str(&text.xml10_content().map_err(xml_err)?);
                }
            }
            Event::GeneralRef(reference) => {
                if let Some((_, value)) = &mut positioned_text {
                    value.push_str(&resolve_entity(&reference.decode().map_err(xml_err)?)?);
                }
            }
            Event::End(element) => {
                if let Some((name, value)) = positioned_text.take() {
                    let stable = if name == b"f" {
                        formula(&value, formula_axes, sheet_axes, defined_names)
                            == ReferenceStatus::Unmoved
                    } else {
                        text_coordinates(&name, &value, axes)
                    };
                    if !stable {
                        return Ok(false);
                    }
                }
                match (
                    element.local_name().as_ref(),
                    parents.iter().rev().nth(1).map(Vec::as_slice),
                ) {
                    (b"row", Some(b"sheetData")) => row = None,
                    (b"c", Some(b"row")) => col += 1,
                    _ => {}
                }
                parents.pop();
            }
            Event::Eof => return Ok(true),
            _ => {}
        }
    }
}

pub(super) fn explicit_rows(
    source: &[u8],
    axes: &SheetAxes,
) -> Result<Option<Vec<u8>>, ParseError> {
    if axes.is_identity() {
        return Ok(None);
    }
    let mut reader = Reader::from_reader(source);
    let mut out = Writer::new(Vec::new());
    let mut depth = 0;
    let mut cursor = 0;
    let mut changed = false;
    loop {
        let before = reader.buffer_position() as usize;
        let event = reader.read_event().map_err(xml_err)?;
        match event {
            Event::Start(ref element) | Event::Empty(ref element)
                if depth == 1 && element.local_name().as_ref() == b"row" =>
            {
                if attr(element, b"r")?.is_none() {
                    let Some(index) = row_index(element, None)? else {
                        return Ok(None);
                    };
                    out.get_mut().extend_from_slice(&source[cursor..before]);
                    if !matches!(event, Event::Empty(_)) || axes.rows.current(index).is_some() {
                        let index = (index + 1).to_string();
                        let mut element = element.clone();
                        element.push_attribute(("r", index.as_str()));
                        out.write_event(if matches!(event, Event::Empty(_)) {
                            Event::Empty(element)
                        } else {
                            Event::Start(element)
                        })
                        .map_err(xml_err)?;
                    }
                    cursor = reader.buffer_position() as usize;
                    changed = true;
                }
            }
            Event::Eof => {
                if !changed {
                    return Ok(None);
                }
                out.get_mut().extend_from_slice(&source[cursor..]);
                return Ok(Some(out.into_inner()));
            }
            _ => {}
        }
        match event {
            Event::Start(_) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(ParseError::DepthExceeded);
                }
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

