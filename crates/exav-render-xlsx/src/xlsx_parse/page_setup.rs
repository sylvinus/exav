// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use crate::xlsx_model::sheet_qualifier::{
    parse_sheet_token, qualified_target, sheet_names_equal, skip_string,
};
use crate::xlsx_model::{CellRange, CellRef, DefinedName, MAX_COLS, MAX_ROWS, SheetId};

use crate::xlsx_parse::ParseError;
use crate::xlsx_parse::package::{XmlAttribute, XmlTemplate, attributes_from_fragment};
use crate::xlsx_parse::read::parse_index;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PageOrientation {
    #[default]
    Default,
    Portrait,
    Landscape,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PageOrder {
    #[default]
    DownThenOver,
    OverThenDown,
}

/// Page margins in inches.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageMargins {
    pub left: f64,
    pub right: f64,
    pub top: f64,
    pub bottom: f64,
    pub header: f64,
    pub footer: f64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PageBreak {
    pub id: u32,
    pub min: Option<u32>,
    pub max: Option<u32>,
    pub manual: bool,
    pub pt: bool,
}

/// Raw worksheet print settings. Consumers clamp values as needed.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SheetPageSetup {
    /// `None` when absent or invalid. ECMA default is 1.
    pub paper_size: Option<u32>,
    /// `None` when absent. ECMA specifies no default.
    pub paper_width: Option<String>,
    /// `None` when absent. ECMA specifies no default.
    pub paper_height: Option<String>,
    pub orientation: PageOrientation,
    /// `None` when absent or invalid. ECMA default is 100.
    pub scale: Option<u32>,
    /// `None` when absent or invalid. ECMA default is 1.
    pub first_page_number: Option<u32>,
    pub use_first_page_number: bool,
    /// `None` when absent or invalid. ECMA default is 1.
    pub fit_to_width: Option<u32>,
    /// `None` when absent or invalid. ECMA default is 1.
    pub fit_to_height: Option<u32>,
    pub page_order: PageOrder,
    pub black_and_white: bool,
    pub draft: bool,
    /// `None` when absent or invalid. ECMA default is 600.
    pub horizontal_dpi: Option<u32>,
    /// `None` when absent or invalid. ECMA default is 600.
    pub vertical_dpi: Option<u32>,
    /// `None` when absent. ECMA default is `none`.
    pub cell_comments: Option<String>,
    /// `None` when absent. ECMA default is `displayed`.
    pub errors: Option<String>,
    /// `None` when absent or invalid. ECMA default is 1.
    pub copies: Option<u32>,
    /// ECMA default is `true`.
    #[serde(default = "default_true")]
    pub use_printer_defaults: bool,
    pub fit_to_page: bool,
    /// ECMA default is `true`.
    #[serde(default = "default_true")]
    pub auto_page_breaks: bool,
    /// `None` if the element is absent or any margin is missing, invalid, negative, or non-finite.
    /// ECMA specifies no default.
    pub margins: Option<PageMargins>,
    pub horizontal_centered: bool,
    pub vertical_centered: bool,
    pub headings: bool,
    pub grid_lines: bool,
    pub grid_lines_set: bool,
    pub row_breaks: Vec<PageBreak>,
    pub col_breaks: Vec<PageBreak>,
}

impl Default for SheetPageSetup {
    fn default() -> Self {
        Self {
            paper_size: None,
            paper_width: None,
            paper_height: None,
            orientation: PageOrientation::default(),
            scale: None,
            first_page_number: None,
            use_first_page_number: false,
            fit_to_width: None,
            fit_to_height: None,
            page_order: PageOrder::default(),
            black_and_white: false,
            draft: false,
            horizontal_dpi: None,
            vertical_dpi: None,
            cell_comments: None,
            errors: None,
            copies: None,
            use_printer_defaults: true,
            fit_to_page: false,
            auto_page_breaks: true,
            margins: None,
            horizontal_centered: false,
            vertical_centered: false,
            headings: false,
            grid_lines: false,
            grid_lines_set: true,
            row_breaks: Vec::new(),
            col_breaks: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

impl SheetPageSetup {
    /// Returns fit width and height in pages, defaulting each to one.
    pub fn fit_dimensions(&self) -> (u32, u32) {
        (
            self.fit_to_width.unwrap_or(1),
            self.fit_to_height.unwrap_or(1),
        )
    }
}

/// Reads print setup from worksheet XML.
pub fn parse_page_setup(source: &[u8]) -> Option<SheetPageSetup> {
    from_template(&XmlTemplate::capture(source).ok()?).ok()
}

/// The print setup of worksheet XML, and its `headerFooter` element.
pub fn parse_print_parts(source: &[u8]) -> Option<(SheetPageSetup, Option<Vec<u8>>)> {
    let template = XmlTemplate::capture(source).ok()?;
    let header_footer = template.child("headerFooter").map(|child| child.bytes.clone());
    Some((from_template(&template).ok()?, header_footer))
}

pub(crate) fn from_template(template: &XmlTemplate) -> Result<SheetPageSetup, ParseError> {
    let mut setup = SheetPageSetup::default();
    if let Some(attributes) = child_attributes(template, "pageSetup")? {
        setup.paper_size = number(&attributes, "paperSize");
        setup.paper_width = attribute(&attributes, "paperWidth").map(str::to_owned);
        setup.paper_height = attribute(&attributes, "paperHeight").map(str::to_owned);
        setup.orientation = match token(&attributes, "orientation") {
            Some("portrait") => PageOrientation::Portrait,
            Some("landscape") => PageOrientation::Landscape,
            _ => PageOrientation::Default,
        };
        setup.scale = number(&attributes, "scale");
        setup.first_page_number = number(&attributes, "firstPageNumber");
        setup.use_first_page_number = bool_attribute(&attributes, "useFirstPageNumber", false);
        setup.fit_to_width = number(&attributes, "fitToWidth");
        setup.fit_to_height = number(&attributes, "fitToHeight");
        if token(&attributes, "pageOrder") == Some("overThenDown") {
            setup.page_order = PageOrder::OverThenDown;
        }
        setup.black_and_white = bool_attribute(&attributes, "blackAndWhite", false);
        setup.draft = bool_attribute(&attributes, "draft", false);
        setup.horizontal_dpi = number(&attributes, "horizontalDpi");
        setup.vertical_dpi = number(&attributes, "verticalDpi");
        setup.cell_comments = token(&attributes, "cellComments").map(str::to_owned);
        setup.errors = token(&attributes, "errors").map(str::to_owned);
        setup.copies = number(&attributes, "copies");
        setup.use_printer_defaults = bool_attribute(&attributes, "usePrinterDefaults", true);
    }
    if let Some(properties) = template.child("sheetPr")
        && let Some(attributes) =
            child_attributes(&template.capture_child(properties)?, "pageSetUpPr")?
    {
        setup.fit_to_page = bool_attribute(&attributes, "fitToPage", false);
        setup.auto_page_breaks = bool_attribute(&attributes, "autoPageBreaks", true);
    }
    if let Some(attributes) = child_attributes(template, "pageMargins")? {
        setup.margins = margins(&attributes);
    }
    if let Some(attributes) = child_attributes(template, "printOptions")? {
        setup.horizontal_centered = bool_attribute(&attributes, "horizontalCentered", false);
        setup.vertical_centered = bool_attribute(&attributes, "verticalCentered", false);
        setup.headings = bool_attribute(&attributes, "headings", false);
        setup.grid_lines = bool_attribute(&attributes, "gridLines", false);
        setup.grid_lines_set = bool_attribute(&attributes, "gridLinesSet", true);
    }
    setup.row_breaks = breaks(template, "rowBreaks")?;
    setup.col_breaks = breaks(template, "colBreaks")?;
    Ok(setup)
}

fn child_attributes(
    template: &XmlTemplate,
    name: &str,
) -> Result<Option<Vec<XmlAttribute>>, ParseError> {
    template
        .child(name)
        .map(|child| attributes_from_fragment(&child.bytes))
        .transpose()
}

fn attribute<'a>(attributes: &'a [XmlAttribute], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|attribute| !attribute.name.contains(':') && attribute.name == name)
        .map(|attribute| attribute.value.as_str())
}

fn token<'a>(attributes: &'a [XmlAttribute], name: &str) -> Option<&'a str> {
    Some(attribute(attributes, name)?.trim_matches([' ', '\t', '\n', '\r']))
}

fn bool_attribute(attributes: &[XmlAttribute], name: &str, default: bool) -> bool {
    match token(attributes, name) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => default,
    }
}

fn number<T: FromStr>(attributes: &[XmlAttribute], name: &str) -> Option<T> {
    attribute(attributes, name)?.trim().parse().ok()
}

fn margins(attributes: &[XmlAttribute]) -> Option<PageMargins> {
    let inches = |name| {
        number::<f64>(attributes, name)
            .filter(|value| value.is_finite() && !value.is_sign_negative())
    };
    Some(PageMargins {
        left: inches("left")?,
        right: inches("right")?,
        top: inches("top")?,
        bottom: inches("bottom")?,
        header: inches("header")?,
        footer: inches("footer")?,
    })
}

fn breaks(template: &XmlTemplate, name: &str) -> Result<Vec<PageBreak>, ParseError> {
    let mut breaks = Vec::new();
    if let Some(container) = template.child(name) {
        let container = template.capture_child(container)?;
        for child in container.children_named("brk") {
            let attributes = attributes_from_fragment(&child.bytes)?;
            if let Some(id) = number(&attributes, "id") {
                breaks.push(PageBreak {
                    id,
                    min: number(&attributes, "min"),
                    max: number(&attributes, "max"),
                    manual: bool_attribute(&attributes, "man", false),
                    pt: bool_attribute(&attributes, "pt", false),
                });
            }
        }
    }
    Ok(breaks)
}

/// Print areas and titles with zero-based, inclusive row and column coordinates.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SheetPrintRanges {
    /// Rectangles with ordered corners and no absolute address flags.
    pub print_area: Vec<CellRange>,
    pub title_rows: Option<(u32, u32)>,
    pub title_cols: Option<(u32, u32)>,
}

/// Reads the sheet-scoped print area and titles from workbook defined names.
pub fn parse_print_ranges(
    names: &[DefinedName],
    sheet: SheetId,
    sheet_name: &str,
) -> SheetPrintRanges {
    let mut ranges = SheetPrintRanges::default();
    for name in names.iter().filter(|name| name.local_sheet == Some(sheet)) {
        let is_area = name.name.eq_ignore_ascii_case("_xlnm.Print_Area");
        if !is_area && !name.name.eq_ignore_ascii_case("_xlnm.Print_Titles") {
            continue;
        }
        let references =
            union_parts(&name.formula).filter_map(|part| print_reference(part, sheet_name));
        if is_area {
            ranges
                .print_area
                .extend(references.map(PrintReference::area));
        } else {
            for reference in references {
                match reference {
                    PrintReference::Rows(rows) => {
                        ranges.title_rows.get_or_insert(rows);
                    }
                    PrintReference::Cols(cols) => {
                        ranges.title_cols.get_or_insert(cols);
                    }
                    PrintReference::Cells(_) => {}
                }
            }
        }
    }
    ranges
}

enum PrintReference {
    Cells(CellRange),
    Rows((u32, u32)),
    Cols((u32, u32)),
}

impl PrintReference {
    fn area(self) -> CellRange {
        match self {
            Self::Cells(range) => CellRange::new(
                CellRef::new(range.start.row, range.start.col),
                CellRef::new(range.end.row, range.end.col),
            ),
            Self::Rows((start, end)) => {
                CellRange::new(CellRef::new(start, 0), CellRef::new(end, MAX_COLS - 1))
            }
            Self::Cols((start, end)) => {
                CellRange::new(CellRef::new(0, start), CellRef::new(MAX_ROWS - 1, end))
            }
        }
    }
}

fn print_reference(part: &str, sheet_name: &str) -> Option<PrintReference> {
    let (address, qualified) = on_sheet(part, sheet_name)?;
    let Some((first, last)) = address.split_once(':') else {
        return CellRange::parse_a1(&address.to_ascii_uppercase())
            .ok()
            .map(PrintReference::Cells);
    };
    let first = first.trim().to_ascii_uppercase();
    let last = if qualified {
        on_sheet(last, sheet_name)?.0
    } else {
        last.trim()
    }
    .to_ascii_uppercase();
    if let (Ok(first), Ok(last)) = (CellRef::parse_a1(&first), CellRef::parse_a1(&last)) {
        return Some(PrintReference::Cells(CellRange::new(first, last)));
    }
    if let (Some(first), Some(last)) = (row_index(&first), row_index(&last)) {
        return Some(PrintReference::Rows((first.min(last), first.max(last))));
    }
    let first = column_index(&first)?;
    let last = column_index(&last)?;
    Some(PrintReference::Cols((first.min(last), first.max(last))))
}

fn row_index(address: &str) -> Option<u32> {
    let digits = address.strip_prefix('$').unwrap_or(address);
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    parse_index(digits, MAX_ROWS).ok()
}

fn column_index(letters: &str) -> Option<u32> {
    CellRef::parse_a1(&format!("{letters}$1"))
        .ok()
        .map(|cell| cell.col)
}

fn on_sheet<'a>(part: &'a str, sheet_name: &str) -> Option<(&'a str, bool)> {
    let part = part.trim();
    if let Some(token) = parse_sheet_token(part, 0)
        && let Some(start) = qualified_target(part, token.end)
    {
        return (!token.name.contains(':') && sheet_names_equal(&token.name, sheet_name))
            .then_some((&part[start..], true));
    }
    Some((part, false))
}

fn union_parts(formula: &str) -> impl Iterator<Item = &str> {
    let formula = formula.trim();
    let formula = formula.strip_prefix('=').unwrap_or(formula).trim();
    let mut remaining = strip_outer_parentheses(formula);
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let mut depth = 0usize;
        for (index, byte) in unquoted_bytes(remaining) {
            match byte {
                b',' if depth == 0 => {
                    let (part, rest) = remaining.split_at(index);
                    remaining = &rest[1..];
                    return Some(part);
                }
                _ => depth = group_depth(depth, byte),
            }
        }
        Some(std::mem::take(&mut remaining))
    })
}

fn strip_outer_parentheses(mut formula: &str) -> &str {
    if !formula.starts_with('(') || !formula.ends_with(')') {
        return formula;
    }
    let after_openings = formula.trim_start_matches(|ch: char| ch == '(' || ch.is_whitespace());
    let opening_end = formula.len() - after_openings.len();
    let closing_start = formula
        .trim_end_matches(|ch: char| ch == ')' || ch.is_whitespace())
        .len();
    let mut depth = formula[..opening_end]
        .bytes()
        .filter(|&b| b == b'(')
        .count();
    let mut outer_depth = depth;
    for (index, byte) in unquoted_bytes(after_openings) {
        depth = group_depth(depth, byte);
        if opening_end + index < closing_start {
            outer_depth = outer_depth.min(depth);
        }
    }
    if depth == 0 {
        for _ in 0..outer_depth {
            formula = formula[1..formula.len() - 1].trim();
        }
    }
    formula
}

fn group_depth(depth: usize, byte: u8) -> usize {
    match byte {
        b'(' | b'[' | b'{' => depth + 1,
        b')' | b']' | b'}' => depth.saturating_sub(1),
        _ => depth,
    }
}

fn unquoted_bytes(formula: &str) -> impl Iterator<Item = (usize, u8)> {
    let mut quoted_end = 0;
    formula.bytes().enumerate().filter(move |&(index, byte)| {
        if index < quoted_end {
            return false;
        }
        match byte {
            b'\'' => {
                if let Some(token) = parse_sheet_token(formula, index) {
                    quoted_end = token.end;
                }
            }
            b'"' => quoted_end = skip_string(formula, index),
            _ => {}
        }
        true
    })
}

