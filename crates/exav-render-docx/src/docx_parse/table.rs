// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Document-story table models and property parsing.

use serde::{Deserialize, Serialize};

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::borders::{Borders, parse_border_spec};
use crate::docx_parse::formatting::{
    CellMargins, ConditionalFormatStyle, FloatingTableProperties, TableCellFormatting,
    TableFormatting, TableLook, TableMeasurement, TableRowFormatting, boolean_child,
};
use crate::docx_parse::inline::{InlineNode, RunContent};
use crate::docx_parse::paragraph::{ParagraphContent, RawAttribute, TrackedChangeInfo};
use crate::docx_parse::scalars::{ColorValue, ShadingProperties};
use crate::docx_parse::styles::{DocDefaults, Style, StyleMap, get_default_paragraph_style};
use crate::docx_parse::xml::{XmlElement, parse_javascript_integer_prefix};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Table {
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<TableFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property_changes: Option<Vec<TablePropertyChange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_widths: Option<Vec<f64>>,
    pub rows: Vec<TableRow>,
    /// Bookmark boundaries after the last row, as source XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing_bookmarks: Option<Vec<String>>,
}

impl Table {
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableRow {
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_attributes: Option<Vec<RawAttribute>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<TableRowFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property_changes: Option<Vec<TableRowPropertyChange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structural_change: Option<TableStructuralChangeInfo>,
    pub cells: Vec<TableCell>,
    /// Bookmark boundaries between the previous row (or the table start) and this row, as source XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_bookmarks: Option<Vec<String>>,
    /// Bookmark boundaries after the last cell, as source XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing_bookmarks: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableCell {
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<Box<TableCellFormatting>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property_changes: Option<Vec<TableCellPropertyChange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structural_change: Option<TableStructuralChangeInfo>,
    pub content: Vec<BlockContent>,
    /// Bookmark boundaries between the previous cell (or the row start) and this cell, as source XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_bookmarks: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TablePropertyChange {
    #[serde(rename = "type")]
    pub node_type: String,
    pub info: TrackedChangeInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_formatting: Option<TableFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_formatting: Option<TableFormatting>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableRowPropertyChange {
    #[serde(rename = "type")]
    pub node_type: String,
    pub info: TrackedChangeInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_formatting: Option<TableRowFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_formatting: Option<TableRowFormatting>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableCellPropertyChange {
    #[serde(rename = "type")]
    pub node_type: String,
    pub info: TrackedChangeInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_formatting: Option<TableCellFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_formatting: Option<TableCellFormatting>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableStructuralChangeInfo {
    #[serde(rename = "type")]
    pub node_type: String,
    pub info: TrackedChangeInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v_merge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v_merge_orig: Option<String>,
}

pub fn parse_table_measurement(element: Option<&XmlElement>) -> Option<TableMeasurement> {
    let element = element?;
    let value = element
        .parse_numeric_attribute(Some("w"), "w", 1.0)
        .unwrap_or(0.0);
    let kind = match element.attribute(Some("w"), "type") {
        Some(value @ ("auto" | "dxa" | "nil" | "pct")) => value,
        _ => "dxa",
    };
    Some(TableMeasurement {
        value,
        kind: kind.to_owned(),
    })
}

pub fn parse_document_table_borders(element: Option<&XmlElement>) -> Option<Borders> {
    let element = element?;
    let borders = Borders {
        top: parse_border_spec(element.child("w", "top")),
        bottom: parse_border_spec(element.child("w", "bottom")),
        left: parse_border_spec(element.child("w", "left")),
        right: parse_border_spec(element.child("w", "right")),
        inside_h: parse_border_spec(element.child("w", "insideH")),
        inside_v: parse_border_spec(element.child("w", "insideV")),
        start: parse_border_spec(element.child("w", "start")),
        end: parse_border_spec(element.child("w", "end")),
        tl2br: parse_border_spec(element.child("w", "tl2br")),
        tr2bl: parse_border_spec(element.child("w", "tr2bl")),
        ..Borders::default()
    };
    (borders != Borders::default()).then_some(borders)
}

pub fn parse_cell_margins(element: Option<&XmlElement>) -> Option<CellMargins> {
    let element = element?;
    let margins = CellMargins {
        top: parse_table_measurement(element.child("w", "top")),
        bottom: parse_table_measurement(element.child("w", "bottom")),
        left: parse_table_measurement(element.child("w", "left")),
        right: parse_table_measurement(element.child("w", "right")),
        start: parse_table_measurement(element.child("w", "start")),
        end: parse_table_measurement(element.child("w", "end")),
    };
    (margins != CellMargins::default()).then_some(margins)
}

pub fn parse_document_shading(element: Option<&XmlElement>) -> Option<ShadingProperties> {
    let element = element?;
    let mut shading = ShadingProperties::default();
    if let Some(fill) = element
        .attribute(Some("w"), "fill")
        .filter(|value| !value.is_empty())
    {
        shading.fill = Some(ColorValue::from_attribute(fill));
    }
    if let Some(theme_fill) = element
        .attribute(Some("w"), "themeFill")
        .filter(|value| !value.is_empty())
    {
        shading.fill = Some(ColorValue {
            theme_color: Some(theme_fill.to_owned()),
            theme_tint: element
                .attribute(Some("w"), "themeFillTint")
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            theme_shade: element
                .attribute(Some("w"), "themeFillShade")
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            ..ColorValue::default()
        });
    }
    if let Some(color) = element
        .attribute(Some("w"), "color")
        .filter(|value| !value.is_empty())
    {
        shading.color = Some(ColorValue::from_attribute(color));
    }
    if let Some(theme_color) = element
        .attribute(Some("w"), "themeColor")
        .filter(|value| !value.is_empty())
    {
        let color = shading.color.get_or_insert_with(ColorValue::default);
        color.theme_color = Some(theme_color.to_owned());
        color.theme_tint = element.attribute(Some("w"), "themeTint").map(str::to_owned);
        color.theme_shade = element
            .attribute(Some("w"), "themeShade")
            .map(str::to_owned);
    }
    shading.pattern = element
        .attribute(Some("w"), "val")
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    (shading != ShadingProperties::default()).then_some(shading)
}

pub fn parse_document_table_look(element: Option<&XmlElement>) -> Option<TableLook> {
    let element = element?;
    let mut look = TableLook::default();
    let named = [
        "firstRow",
        "lastRow",
        "firstColumn",
        "lastColumn",
        "noHBand",
        "noVBand",
    ]
    .into_iter()
    .any(|attribute| element.attribute(Some("w"), attribute).is_some());
    if let Some(raw) = element
        .attribute(Some("w"), "val")
        .filter(|value| !value.is_empty())
    {
        look.value = Some(raw.chars().take(8).collect());
        if let Some(bits) = parse_javascript_hex_prefix(raw).filter(|_| !named) {
            look.first_row = Some(bits & 0x0020 != 0);
            look.last_row = Some(bits & 0x0040 != 0);
            look.first_column = Some(bits & 0x0080 != 0);
            look.last_column = Some(bits & 0x0100 != 0);
            look.no_h_band = Some(bits & 0x0200 != 0);
            look.no_v_band = Some(bits & 0x0400 != 0);
        }
    }
    for (attribute, slot) in [
        ("firstRow", &mut look.first_row),
        ("lastRow", &mut look.last_row),
        ("firstColumn", &mut look.first_column),
        ("lastColumn", &mut look.last_column),
        ("noHBand", &mut look.no_h_band),
        ("noVBand", &mut look.no_v_band),
    ] {
        if let Some(raw) = element.attribute(Some("w"), attribute) {
            *slot = Some(!matches_ci(raw, &["0", "false", "off"]));
        }
    }
    Some(look)
}

pub fn parse_conditional_format_style(
    element: Option<&XmlElement>,
) -> Option<ConditionalFormatStyle> {
    let element = element?;
    let mut style = ConditionalFormatStyle::default();
    if let Some(raw) = element
        .attribute(Some("w"), "val")
        .filter(|value| value.chars().count() == 12)
    {
        let bits: Vec<_> = raw.chars().collect();
        style.first_row = Some(bits[0] == '1');
        style.last_row = Some(bits[1] == '1');
        style.first_column = Some(bits[2] == '1');
        style.last_column = Some(bits[3] == '1');
        style.odd_v_band = Some(bits[4] == '1');
        style.even_v_band = Some(bits[5] == '1');
        style.odd_h_band = Some(bits[6] == '1');
        style.even_h_band = Some(bits[7] == '1');
        style.nw_cell = Some(bits[8] == '1');
        style.ne_cell = Some(bits[9] == '1');
        style.sw_cell = Some(bits[10] == '1');
        style.se_cell = Some(bits[11] == '1');
    }
    for (attribute, slot) in [
        ("firstRow", &mut style.first_row),
        ("lastRow", &mut style.last_row),
        ("firstColumn", &mut style.first_column),
        ("lastColumn", &mut style.last_column),
        ("oddHBand", &mut style.odd_h_band),
        ("evenHBand", &mut style.even_h_band),
        ("oddVBand", &mut style.odd_v_band),
        ("evenVBand", &mut style.even_v_band),
        ("firstRowFirstColumn", &mut style.nw_cell),
        ("firstRowLastColumn", &mut style.ne_cell),
        ("lastRowFirstColumn", &mut style.sw_cell),
        ("lastRowLastColumn", &mut style.se_cell),
    ] {
        if let Some(raw) = element.attribute(Some("w"), attribute) {
            *slot = Some(!matches_ci(raw, &["0", "false", "off"]));
        }
    }
    (style != ConditionalFormatStyle::default()).then_some(style)
}

pub fn parse_floating_table_properties(
    element: Option<&XmlElement>,
) -> Option<FloatingTableProperties> {
    let element = element?;
    let floating = FloatingTableProperties {
        horz_anchor: attribute_in(element, "horzAnchor", &["margin", "page", "text"]),
        vert_anchor: attribute_in(element, "vertAnchor", &["margin", "page", "text"]),
        tblp_x: element.parse_numeric_attribute(Some("w"), "tblpX", 1.0),
        tblp_x_spec: attribute_nonempty(element, "tblpXSpec"),
        tblp_y: element.parse_numeric_attribute(Some("w"), "tblpY", 1.0),
        tblp_y_spec: attribute_nonempty(element, "tblpYSpec"),
        top_from_text: element.parse_numeric_attribute(Some("w"), "topFromText", 1.0),
        bottom_from_text: element.parse_numeric_attribute(Some("w"), "bottomFromText", 1.0),
        left_from_text: element.parse_numeric_attribute(Some("w"), "leftFromText", 1.0),
        right_from_text: element.parse_numeric_attribute(Some("w"), "rightFromText", 1.0),
    };
    (floating != FloatingTableProperties::default()).then_some(floating)
}

pub fn parse_document_table_properties(element: Option<&XmlElement>) -> Option<TableFormatting> {
    let element = element?;
    let mut formatting = TableFormatting::default();
    formatting.caption = element
        .child("w", "tblCaption")
        .and_then(|child| child.attribute(Some("w"), "val"))
        .map(str::to_owned);
    formatting.description = element
        .child("w", "tblDescription")
        .and_then(|child| child.attribute(Some("w"), "val"))
        .map(str::to_owned);
    formatting.width = parse_table_measurement(element.child("w", "tblW"));
    formatting.justification = element
        .child("w", "jc")
        .and_then(|child| child.attribute(Some("w"), "val"))
        .and_then(|value| match value {
            "left" | "center" | "right" => Some(value.to_owned()),
            "start" => Some("left".to_owned()),
            _ => None,
        });
    formatting.cell_spacing = parse_table_measurement(element.child("w", "tblCellSpacing"));
    formatting.indent = parse_table_measurement(element.child("w", "tblInd"));
    formatting.borders =
        parse_document_table_borders(element.child("w", "tblBorders")).map(Box::new);
    formatting.cell_margins = parse_cell_margins(element.child("w", "tblCellMar"));
    formatting.layout = child_attribute_in(element, "tblLayout", "type", &["fixed", "autofit"]);
    formatting.style_id = child_attribute_nonempty(element, "tblStyle", "val");
    formatting.style_row_band_size = child_number(element, "tblStyleRowBandSize", "val")
        .filter(|value| *value > 0.0 && *value <= 1024.0);
    formatting.style_col_band_size = child_number(element, "tblStyleColBandSize", "val")
        .filter(|value| *value > 0.0 && *value <= 1024.0);
    formatting.look = parse_document_table_look(element.child("w", "tblLook"));
    formatting.shading = parse_document_shading(element.child("w", "shd"));
    formatting.overlap = child_attribute_in(element, "tblOverlap", "val", &["never", "overlap"]);
    formatting.floating = parse_floating_table_properties(element.child("w", "tblpPr"));
    formatting.bidi = element
        .child("w", "bidiVisual")
        .filter(|child| child.parse_boolean("w"))
        .map(|_| true);
    (formatting != TableFormatting::default()).then_some(formatting)
}

/// Whether a `w:tr` holds only known-inert structure, runs with a direct
/// `w:vanish` and paragraphs whose mark is hidden. A visible paragraph mark
/// keeps its line even in an empty paragraph, so it keeps the row. Anything
/// else, including an element this list has never heard of, keeps the row.
/// Read from the source because later stages can lose field results, form
/// controls and imported content.
pub fn row_is_hidden_content_only(
    row: &XmlElement,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
) -> bool {
    let mut pending: Vec<_> = row.child_elements().collect();
    while let Some(element) = pending.pop() {
        let name = element.local_name();
        if element.namespace_prefix() != Some("w") {
            return false;
        }
        match name {
            "tblPrEx" | "trPr" | "tcPr" | "proofErr" | "bookmarkStart" | "bookmarkEnd"
            | "commentRangeStart" | "commentRangeEnd" => {}
            "p" => {
                if !paragraph_mark_hidden(element, styles, doc_defaults) {
                    return false;
                }
                pending.extend(element.child_elements());
            }
            "tc" | "fldSimple" => pending.extend(element.child_elements()),
            "pPr" => {
                if element.child("w", "shd").is_some() || element.child("w", "pBdr").is_some() {
                    return false;
                }
            }
            "r" => {
                let vanished = element
                    .child("w", "rPr")
                    .and_then(|properties| properties.child("w", "vanish"))
                    .is_some_and(|vanish| vanish.parse_boolean("w"));
                if !vanished {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// The paragraph mark's `w:vanish`, resolved as for a run: direct on the mark
/// wins; otherwise it toggles across the document defaults, the paragraph
/// style (or the default one) and the mark's character style (§17.7.3). A
/// style id naming a style of another type is ignored.
fn paragraph_mark_hidden(
    paragraph: &XmlElement,
    styles: Option<&StyleMap>,
    doc_defaults: Option<&DocDefaults>,
) -> bool {
    let properties = paragraph.child("w", "pPr");
    let mark = properties.and_then(|properties| properties.child("w", "rPr"));
    if let Some(vanish) = mark.and_then(|mark| mark.child("w", "vanish")) {
        return vanish.parse_boolean("w");
    }
    let paragraph_style = styles.and_then(|styles| {
        let default = get_default_paragraph_style(styles);
        referenced_style(styles, properties, "pStyle", "paragraph")
            .or(default.filter(|style| style.style_type == "paragraph"))
    });
    let character_style =
        styles.and_then(|styles| referenced_style(styles, mark, "rStyle", "character"));
    let defaults = doc_defaults_hidden(doc_defaults).unwrap_or(false);
    let paragraph = style_hidden(paragraph_style).unwrap_or(false);
    let character = style_hidden(character_style).unwrap_or(false);
    defaults ^ paragraph ^ character
}

fn doc_defaults_hidden(doc_defaults: Option<&DocDefaults>) -> Option<bool> {
    doc_defaults?.r_pr.as_ref()?.hidden
}

fn referenced_style<'a>(
    styles: &'a StyleMap,
    parent: Option<&XmlElement>,
    name: &str,
    style_type: &str,
) -> Option<&'a Style> {
    let id = parent?.child("w", name)?.attribute(Some("w"), "val")?;
    styles
        .get(id)
        .filter(|style| style.style_type == style_type)
}

fn style_hidden(style: Option<&Style>) -> Option<bool> {
    style?.r_pr.as_ref()?.hidden
}

pub fn parse_document_table_row_properties(
    element: Option<&XmlElement>,
) -> Option<TableRowFormatting> {
    let element = element?;
    let mut formatting = TableRowFormatting::default();
    if let Some(height) = element.child("w", "trHeight") {
        if let Some(value) = height
            .parse_numeric_attribute(Some("w"), "val", 1.0)
            .filter(|value| *value > 0.0)
        {
            formatting.height = Some(TableMeasurement {
                value,
                kind: "dxa".to_owned(),
            });
        }
        formatting.height_rule = height
            .attribute(Some("w"), "hRule")
            .filter(|value| matches!(*value, "auto" | "atLeast" | "exact"))
            .map(str::to_owned);
    }
    formatting.header = boolean_child(element, "tblHeader");
    formatting.cant_split = boolean_child(element, "cantSplit");
    formatting.justification =
        child_attribute_in(element, "jc", "val", &["left", "center", "right"]);
    formatting.hidden = true_child(element, "hidden");
    formatting.conditional_format = parse_conditional_format_style(element.child("w", "cnfStyle"));
    formatting.grid_before = child_number(element, "gridBefore", "val")
        .filter(|value| *value >= 0.0 && *value <= 16_384.0);
    formatting.grid_after = child_number(element, "gridAfter", "val")
        .filter(|value| *value >= 0.0 && *value <= 16_384.0);
    formatting.width_before = parse_table_measurement(element.child("w", "wBefore"));
    formatting.width_after = parse_table_measurement(element.child("w", "wAfter"));
    (formatting != TableRowFormatting::default()).then_some(formatting)
}

pub fn parse_document_table_cell_properties(
    element: Option<&XmlElement>,
) -> Option<TableCellFormatting> {
    let element = element?;
    let mut formatting = TableCellFormatting::default();
    formatting.width = parse_table_measurement(element.child("w", "tcW"));
    formatting.borders =
        parse_document_table_borders(element.child("w", "tcBorders")).map(Box::new);
    formatting.margins = parse_cell_margins(element.child("w", "tcMar"));
    formatting.shading = parse_document_shading(element.child("w", "shd"));
    formatting.vertical_align =
        child_attribute_in(element, "vAlign", "val", &["top", "center", "bottom"]);
    formatting.text_direction = child_attribute_nonempty(element, "textDirection", "val");
    formatting.grid_span = child_number(element, "gridSpan", "val")
        .filter(|value| *value > 1.0)
        .map(|value| value.min(16_384.0));
    formatting.v_merge = element.child("w", "vMerge").map(|merge| {
        if merge.attribute(Some("w"), "val") == Some("restart") {
            "restart"
        } else {
            "continue"
        }
        .to_owned()
    });
    formatting.fit_text = true_child(element, "tcFitText");
    formatting.no_wrap = true_child(element, "noWrap");
    formatting.hide_mark = true_child(element, "hideMark");
    formatting.conditional_format = parse_conditional_format_style(element.child("w", "cnfStyle"));
    (formatting != TableCellFormatting::default()).then_some(formatting)
}

pub fn parse_table_property_changes(
    element: Option<&XmlElement>,
    current: Option<&TableFormatting>,
) -> Option<Vec<TablePropertyChange>> {
    let changes: Vec<_> = element?
        .children_named("w", "tblPrChange")
        .take(1)
        .filter_map(|change| {
            let previous = parse_document_table_properties(change.child("w", "tblPr"));
            let current = current.cloned();
            (previous.is_some() || current.is_some()).then(|| TablePropertyChange {
                node_type: "tablePropertyChange".to_owned(),
                info: parse_change_info(change),
                previous_formatting: previous,
                current_formatting: current,
            })
        })
        .collect();
    (!changes.is_empty()).then_some(changes)
}

pub fn parse_table_row_property_changes(
    element: Option<&XmlElement>,
    current: Option<&TableRowFormatting>,
) -> Option<Vec<TableRowPropertyChange>> {
    let changes: Vec<_> = element?
        .children_named("w", "trPrChange")
        .take(1)
        .filter_map(|change| {
            let previous = parse_document_table_row_properties(change.child("w", "trPr"));
            let current = current.cloned();
            (previous.is_some() || current.is_some()).then(|| TableRowPropertyChange {
                node_type: "tableRowPropertyChange".to_owned(),
                info: parse_change_info(change),
                previous_formatting: previous,
                current_formatting: current,
            })
        })
        .collect();
    (!changes.is_empty()).then_some(changes)
}

pub fn parse_table_cell_property_changes(
    element: Option<&XmlElement>,
    current: Option<&TableCellFormatting>,
) -> Option<Vec<TableCellPropertyChange>> {
    let changes: Vec<_> = element?
        .children_named("w", "tcPrChange")
        .take(1)
        .filter_map(|change| {
            let previous = parse_document_table_cell_properties(change.child("w", "tcPr"));
            let current = current.cloned();
            (previous.is_some() || current.is_some()).then(|| TableCellPropertyChange {
                node_type: "tableCellPropertyChange".to_owned(),
                info: parse_change_info(change),
                previous_formatting: previous,
                current_formatting: current,
            })
        })
        .collect();
    (!changes.is_empty()).then_some(changes)
}

pub fn parse_table_row_structural_change(
    element: Option<&XmlElement>,
) -> Option<TableStructuralChangeInfo> {
    let element = element?;
    if let Some(change) = element.child("w", "ins") {
        return Some(structural_change("tableRowInsertion", change));
    }
    element
        .child("w", "del")
        .map(|change| structural_change("tableRowDeletion", change))
}

pub fn parse_table_cell_structural_change(
    element: Option<&XmlElement>,
) -> Option<TableStructuralChangeInfo> {
    let element = element?;
    if let Some(change) = element.child("w", "cellIns") {
        return Some(structural_change("tableCellInsertion", change));
    }
    if let Some(change) = element.child("w", "cellDel") {
        return Some(structural_change("tableCellDeletion", change));
    }
    element.child("w", "cellMerge").map(|change| {
        let mut parsed = structural_change("tableCellMerge", change);
        parsed.v_merge = annotation_v_merge(change.attribute(Some("w"), "vMerge"));
        parsed.v_merge_orig = annotation_v_merge(change.attribute(Some("w"), "vMergeOrig"));
        parsed
    })
}

pub fn parse_table_grid(element: Option<&XmlElement>) -> Option<Vec<f64>> {
    let widths: Vec<_> = element?
        .children_named("w", "gridCol")
        .map(|column| {
            column
                .parse_numeric_attribute(Some("w"), "w", 1.0)
                .unwrap_or(0.0)
        })
        .collect();
    (!widths.is_empty() && widths.iter().any(|width| *width > 0.0)).then_some(widths)
}

pub fn infer_implicit_single_cell_row_spans(table: &mut Table) {
    let max_columns = table
        .rows
        .iter()
        .map(|row| row_grid_span(row) + row_skipped_columns(row))
        .fold(
            table
                .column_widths
                .as_ref()
                .map_or(0.0, |grid| grid.len() as f64),
            f64::max,
        );
    if max_columns <= 1.0 {
        return;
    }
    for row in &mut table.rows {
        if row.cells.len() != 1 {
            continue;
        }
        let max_columns = max_columns - row_skipped_columns(row);
        let cell = &mut row.cells[0];
        let formatting = cell
            .formatting
            .get_or_insert_with(Default::default);
        let current_span = formatting.grid_span.unwrap_or(1.0);
        if current_span >= max_columns
            || formatting.v_merge.is_some()
            || formatting.grid_span.is_some()
        {
            continue;
        }
        formatting.grid_span = Some(max_columns);
    }
}

fn row_skipped_columns(row: &TableRow) -> f64 {
    row.formatting.as_ref().map_or(0.0, |formatting| {
        formatting.grid_before.unwrap_or(0.0) + formatting.grid_after.unwrap_or(0.0)
    })
}

fn row_grid_span(row: &TableRow) -> f64 {
    row.cells
        .iter()
        .map(|cell| {
            cell.formatting
                .as_ref()
                .and_then(|formatting| formatting.grid_span)
                .unwrap_or(1.0)
        })
        .sum()
}

fn parse_change_info(element: &XmlElement) -> TrackedChangeInfo {
    let id = element
        .attribute(Some("w"), "id")
        .and_then(parse_javascript_integer_prefix)
        .filter(|id| id.fract() == 0.0 && *id >= 0.0)
        .unwrap_or(0.0);
    let author = element
        .attribute(Some("w"), "author")
        .unwrap_or_default()
        .trim();
    let date = element
        .attribute(Some("w"), "date")
        .unwrap_or_default()
        .trim();
    TrackedChangeInfo {
        id,
        author: if author.is_empty() { "Unknown" } else { author }.to_owned(),
        date: (!date.is_empty()).then(|| date.to_owned()),
    }
}

fn structural_change(node_type: &str, element: &XmlElement) -> TableStructuralChangeInfo {
    TableStructuralChangeInfo {
        node_type: node_type.to_owned(),
        info: parse_change_info(element),
        v_merge: None,
        v_merge_orig: None,
    }
}

fn annotation_v_merge(value: Option<&str>) -> Option<String> {
    value
        .filter(|value| matches!(*value, "rest" | "cont"))
        .map(str::to_owned)
}

fn true_child(parent: &XmlElement, name: &str) -> Option<bool> {
    parent
        .child("w", name)
        .filter(|element| element.parse_boolean("w"))
        .map(|_| true)
}

fn child_number(parent: &XmlElement, child: &str, attribute: &str) -> Option<f64> {
    parent
        .child("w", child)
        .and_then(|element| element.parse_numeric_attribute(Some("w"), attribute, 1.0))
}

fn child_attribute_nonempty(parent: &XmlElement, child: &str, attribute: &str) -> Option<String> {
    parent
        .child("w", child)?
        .attribute(Some("w"), attribute)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn child_attribute_in(
    parent: &XmlElement,
    child: &str,
    attribute: &str,
    allowed: &[&str],
) -> Option<String> {
    let value = parent.child("w", child)?.attribute(Some("w"), attribute)?;
    allowed.contains(&value).then(|| value.to_owned())
}

fn attribute_nonempty(element: &XmlElement, attribute: &str) -> Option<String> {
    element
        .attribute(Some("w"), attribute)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn attribute_in(element: &XmlElement, attribute: &str, allowed: &[&str]) -> Option<String> {
    let value = element.attribute(Some("w"), attribute)?;
    allowed.contains(&value).then(|| value.to_owned())
}

fn matches_ci(value: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

fn parse_javascript_hex_prefix(raw: &str) -> Option<u32> {
    let trimmed = raw.trim_start();
    let unsigned = trimmed
        .strip_prefix('+')
        .or_else(|| trimmed.strip_prefix('-'))
        .unwrap_or(trimmed);
    let unsigned = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
        .unwrap_or(unsigned);
    let digits: String = unsigned
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    if digits.is_empty() {
        None
    } else {
        u64::from_str_radix(&digits.chars().take(16).collect::<String>(), 16)
            .ok()
            .map(|value| value as u32)
    }
}

