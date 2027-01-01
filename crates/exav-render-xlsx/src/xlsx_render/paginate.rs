// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::fmt;

use crate::xlsx_model::CellRange;

const PT_PER_IN: f64 = 72.0;
const MM_PER_IN: f64 = 25.4;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaperSize {
    pub width_pt: f64,
    pub height_pt: f64,
}

impl PaperSize {
    /// Default paper size when no paper code is present.
    pub const LETTER: Self = Self::inches(8.5, 11.0);

    const fn inches(width: f64, height: f64) -> Self {
        Self {
            width_pt: width * PT_PER_IN,
            height_pt: height * PT_PER_IN,
        }
    }

    fn millimeters(width: f64, height: f64) -> Self {
        Self::inches(width / MM_PER_IN, height / MM_PER_IN)
    }
}

/// Looks up Windows DMPAPER dimensions before applying page orientation.
pub fn paper_size_for_code(code: u32) -> Option<PaperSize> {
    Some(match code {
        1 | 2 | 18 => PaperSize::LETTER,
        3 | 17 => PaperSize::inches(11.0, 17.0),
        4 => PaperSize::inches(17.0, 11.0),
        5 => PaperSize::inches(8.5, 14.0),
        6 => PaperSize::inches(5.5, 8.5),
        7 => PaperSize::inches(7.25, 10.5),
        8 | 67 => PaperSize::millimeters(297.0, 420.0),
        9 | 10 | 55 => PaperSize::millimeters(210.0, 297.0),
        11 | 61 => PaperSize::millimeters(148.0, 210.0),
        12 => PaperSize::millimeters(250.0, 354.0),
        13 | 62 => PaperSize::millimeters(182.0, 257.0),
        14 | 41 => PaperSize::inches(8.5, 13.0),
        15 => PaperSize::millimeters(215.0, 275.0),
        16 => PaperSize::inches(10.0, 14.0),
        19 => PaperSize::inches(3.875, 8.875),
        20 => PaperSize::inches(4.125, 9.5),
        21 => PaperSize::inches(4.5, 10.375),
        22 => PaperSize::inches(4.75, 11.0),
        23 => PaperSize::inches(5.0, 11.5),
        24 => PaperSize::inches(17.0, 22.0),
        25 => PaperSize::inches(22.0, 34.0),
        26 => PaperSize::inches(34.0, 44.0),
        27 => PaperSize::millimeters(110.0, 220.0),
        28 => PaperSize::millimeters(162.0, 229.0),
        29 => PaperSize::millimeters(324.0, 458.0),
        30 => PaperSize::millimeters(229.0, 324.0),
        31 => PaperSize::millimeters(114.0, 162.0),
        32 => PaperSize::millimeters(114.0, 229.0),
        33 | 42 => PaperSize::millimeters(250.0, 353.0),
        34 => PaperSize::millimeters(176.0, 250.0),
        35 => PaperSize::millimeters(176.0, 125.0),
        36 => PaperSize::millimeters(110.0, 230.0),
        37 => PaperSize::inches(3.875, 7.5),
        38 => PaperSize::inches(3.625, 6.5),
        39 => PaperSize::inches(14.875, 11.0),
        40 => PaperSize::inches(8.5, 12.0),
        43 => PaperSize::millimeters(100.0, 148.0),
        44 => PaperSize::inches(9.0, 11.0),
        45 => PaperSize::inches(10.0, 11.0),
        46 => PaperSize::inches(15.0, 11.0),
        47 => PaperSize::millimeters(220.0, 220.0),
        50 | 56 => PaperSize::inches(9.5, 12.0),
        51 => PaperSize::inches(9.5, 15.0),
        52 => PaperSize::inches(11.69, 18.0),
        53 => PaperSize::inches(9.27, 12.69),
        54 => PaperSize::LETTER,
        57 => PaperSize::millimeters(227.0, 356.0),
        58 => PaperSize::millimeters(305.0, 487.0),
        59 => PaperSize::inches(8.5, 12.69),
        60 => PaperSize::millimeters(210.0, 330.0),
        63 | 68 => PaperSize::millimeters(322.0, 445.0),
        64 => PaperSize::millimeters(174.0, 235.0),
        65 => PaperSize::millimeters(201.0, 276.0),
        66 => PaperSize::millimeters(420.0, 594.0),
        _ => return None,
    })
}

/// Converts a positive paper width or height with an `mm`, `cm`, or `in` suffix to points.
pub fn parse_paper_dimension(value: &str) -> Option<f64> {
    let value = value.trim();
    let (amount, unit) = value.split_at_checked(value.len().checked_sub(2)?)?;
    let inches_per_unit = match unit {
        "mm" => 1.0 / MM_PER_IN,
        "cm" => 10.0 / MM_PER_IN,
        "in" => 1.0,
        _ => return None,
    };
    if !amount
        .split('.')
        .all(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let points = amount.parse::<f64>().ok()? * inches_per_unit * PT_PER_IN;
    (points.is_finite() && points > 0.0).then_some(points)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Margins {
    pub left: f64,
    pub right: f64,
    pub top: f64,
    pub bottom: f64,
    pub header: f64,
    pub footer: f64,
}

impl Margins {
    pub const EXCEL_NORMAL: Self = Self {
        left: 0.7 * PT_PER_IN,
        right: 0.7 * PT_PER_IN,
        top: 0.75 * PT_PER_IN,
        bottom: 0.75 * PT_PER_IN,
        header: 0.3 * PT_PER_IN,
        footer: 0.3 * PT_PER_IN,
    };

    /// Subtracts the page margins. Headers and footers lie inside the vertical margins.
    fn printable_size(self, paper: PaperSize) -> Result<(f64, f64), PaginateError> {
        let width = paper.width_pt - self.left - self.right;
        let height = paper.height_pt - self.top - self.bottom;
        if [paper.width_pt, paper.height_pt, width, height]
            .into_iter()
            .any(|size| !size.is_finite() || size <= 0.0)
            || [
                self.left,
                self.right,
                self.top,
                self.bottom,
                self.header,
                self.footer,
            ]
            .into_iter()
            .any(|margin| !margin.is_finite() || margin < 0.0)
        {
            return Err(PaginateError::InvalidPaper);
        }
        Ok((width, height))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PrintScaling {
    Percent(u32),
    /// A page limit of zero leaves that axis unconstrained.
    FitTo {
        width_pages: u32,
        height_pages: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PageOrder {
    DownThenOver,
    OverThenDown,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrintLayoutInput<'a> {
    /// Paper dimensions before the landscape swap.
    pub paper: PaperSize,
    pub orientation_landscape: bool,
    pub margins: Margins,
    pub scaling: PrintScaling,
    /// Track sizes cover all area and title indices. Non-finite or non-positive sizes count as zero.
    pub row_heights_pt: &'a [f64],
    pub col_widths_pt: &'a [f64],
    pub areas: &'a [CellRange],
    /// Inclusive zero-based title row indices.
    pub title_rows: Option<(u32, u32)>,
    /// Inclusive zero-based title column indices.
    pub title_cols: Option<(u32, u32)>,
    /// The `brk` ID is the one-based last row before the break and the zero-based first row after it.
    pub row_breaks: &'a [u32],
    /// The `brk` ID is the one-based last column before the break and the zero-based first column after it.
    pub col_breaks: &'a [u32],
    pub page_order: PageOrder,
    pub center_horizontally: bool,
    pub center_vertically: bool,
    /// Row heading width and column heading height in sheet points.
    pub headings: Option<(f64, f64)>,
    /// Maximum total number of pages across all print areas.
    pub max_pages: usize,
}

/// A page with inclusive zero-based row and column ranges.
#[derive(Debug, Clone, PartialEq)]
pub struct PrintPage {
    pub area_index: usize,
    pub paper: PaperSize,
    pub scale: f64,
    pub content_origin_pt: (f64, f64),
    /// Scaled extent before clipping to the printable box.
    pub content_size_pt: (f64, f64),
    pub rows: (u32, u32),
    pub cols: (u32, u32),
    pub repeated_rows: Option<(u32, u32)>,
    pub repeated_cols: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PaginateError {
    TracksTooShort,
    InvalidTitles,
    InvalidPaper,
    TooManyPages { pages: u64, limit: u64 },
}

impl fmt::Display for PaginateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TracksTooShort => f.write_str("print area or title exceeds the supplied tracks"),
            Self::InvalidTitles => f.write_str("print title range starts after it ends"),
            Self::InvalidPaper => f.write_str("invalid paper dimensions, margins, or headings"),
            Self::TooManyPages { pages, limit } => {
                write!(f, "print layout requires {pages} pages (limit {limit})")
            }
        }
    }
}

impl std::error::Error for PaginateError {}

/// Starts each print area on a new page and emits its row and column bands in page order.
/// Bands repeat only the titles before their first track and count them toward capacity.
/// We chose this rule for overlapping titles. Excel's behavior is unverified.
pub fn paginate(input: &PrintLayoutInput<'_>) -> Result<Vec<PrintPage>, PaginateError> {
    let mut paper = input.paper;
    if input.orientation_landscape {
        std::mem::swap(&mut paper.width_pt, &mut paper.height_pt);
    }
    let (printable_width, printable_height) = input.margins.printable_size(paper)?;
    let (heading_width, heading_height) = input.headings.unwrap_or((0.0, 0.0));
    if !(heading_width.is_finite() && heading_width >= 0.0)
        || !(heading_height.is_finite() && heading_height >= 0.0)
    {
        return Err(PaginateError::InvalidPaper);
    }
    if input.areas.iter().any(|area| {
        area.start.row as usize >= input.row_heights_pt.len()
            || area.end.row as usize >= input.row_heights_pt.len()
            || area.start.col as usize >= input.col_widths_pt.len()
            || area.end.col as usize >= input.col_widths_pt.len()
    }) {
        return Err(PaginateError::TracksTooShort);
    }
    let rows = Axis::new(
        input.row_heights_pt,
        input.title_rows,
        heading_height,
        printable_height,
    )?;
    let cols = Axis::new(
        input.col_widths_pt,
        input.title_cols,
        heading_width,
        printable_width,
    )?;
    let scale = effective_scale(input, &rows, &cols);
    let (row_breaks, col_breaks) = match input.scaling {
        PrintScaling::Percent(_) => (
            sorted_breaks(input.row_breaks),
            sorted_breaks(input.col_breaks),
        ),
        PrintScaling::FitTo { .. } => (Vec::new(), Vec::new()),
    };

    let page_count = input.areas.iter().fold(0_u64, |total, area| {
        let row_count = rows
            .bands((area.start.row, area.end.row), scale, &row_breaks)
            .count() as u64;
        let col_count = cols
            .bands((area.start.col, area.end.col), scale, &col_breaks)
            .count() as u64;
        total.saturating_add(row_count.saturating_mul(col_count))
    });
    let limit = input.max_pages as u64;
    if page_count > limit {
        return Err(PaginateError::TooManyPages {
            pages: page_count,
            limit,
        });
    }

    let mut pages = Vec::new();
    for (area_index, area) in input.areas.iter().enumerate() {
        let row_bands: Vec<_> = rows
            .bands((area.start.row, area.end.row), scale, &row_breaks)
            .collect();
        let col_bands: Vec<_> = cols
            .bands((area.start.col, area.end.col), scale, &col_breaks)
            .collect();
        let mut push_page = |row: &Band, col: &Band| {
            let width = col.content_pt * scale;
            let height = row.content_pt * scale;
            pages.push(PrintPage {
                area_index,
                paper,
                scale,
                content_origin_pt: (
                    content_origin(
                        input.margins.left,
                        printable_width,
                        width,
                        input.center_horizontally,
                    ),
                    content_origin(
                        input.margins.top,
                        printable_height,
                        height,
                        input.center_vertically,
                    ),
                ),
                content_size_pt: (width, height),
                rows: row.range,
                cols: col.range,
                repeated_rows: row.repeated_titles,
                repeated_cols: col.repeated_titles,
            });
        };
        match input.page_order {
            PageOrder::DownThenOver => {
                for col in &col_bands {
                    for row in &row_bands {
                        push_page(row, col);
                    }
                }
            }
            PageOrder::OverThenDown => {
                for row in &row_bands {
                    for col in &col_bands {
                        push_page(row, col);
                    }
                }
            }
        }
    }
    Ok(pages)
}

/// Clamps Percent to 10–400 or finds the largest whole 10–100 fit across all areas.
fn effective_scale(input: &PrintLayoutInput<'_>, rows: &Axis<'_>, cols: &Axis<'_>) -> f64 {
    let percent = match input.scaling {
        PrintScaling::Percent(percent) => percent.clamp(10, 400),
        PrintScaling::FitTo {
            width_pages,
            height_pages,
        } => (10..=100)
            .rev()
            .find(|&percent| {
                let scale = f64::from(percent) / 100.0;
                input.areas.iter().all(|area| {
                    cols.fits((area.start.col, area.end.col), scale, width_pages)
                        && rows.fits((area.start.row, area.end.row), scale, height_pages)
                })
            })
            .unwrap_or(10),
    };
    f64::from(percent) / 100.0
}

/// Centers the scaled band, titles, and headings in the printable extent when requested, or starts at the margin.
fn content_origin(margin: f64, printable: f64, content: f64, centered: bool) -> f64 {
    if centered {
        margin + (printable - content).max(0.0) / 2.0
    } else {
        margin
    }
}

fn sorted_breaks(breaks: &[u32]) -> Vec<u32> {
    let mut breaks = breaks.to_vec();
    breaks.sort_unstable();
    breaks.dedup();
    breaks
}

fn track_size(size: f64) -> f64 {
    if size.is_finite() && size > 0.0 {
        size
    } else {
        0.0
    }
}

fn fits_capacity(size: f64, capacity: f64) -> bool {
    size.is_finite() && size <= capacity * (1.0 + 1e-9)
}

#[derive(Debug, Clone, PartialEq)]
struct Axis<'a> {
    tracks: &'a [f64],
    titles: Option<(u32, u32)>,
    title_prefix_pt: Vec<f64>,
    heading_pt: f64,
    printable_pt: f64,
}

#[derive(Debug, Clone, PartialEq)]
struct Band {
    range: (u32, u32),
    repeated_titles: Option<(u32, u32)>,
    content_pt: f64,
    fits: bool,
}

impl<'a> Axis<'a> {
    fn new(
        tracks: &'a [f64],
        titles: Option<(u32, u32)>,
        heading_pt: f64,
        printable_pt: f64,
    ) -> Result<Self, PaginateError> {
        let title_prefix_pt = if let Some((first, last)) = titles {
            if first > last {
                return Err(PaginateError::InvalidTitles);
            }
            tracks
                .get(first as usize..=last as usize)
                .ok_or(PaginateError::TracksTooShort)?
                .iter()
                .copied()
                .map(track_size)
                .scan(0.0, |total, size| {
                    *total += size;
                    Some(*total)
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            tracks,
            titles,
            title_prefix_pt,
            heading_pt,
            printable_pt,
        })
    }

    fn repeated_titles(&self, start: u32) -> Option<(u32, u32)> {
        self.titles
            .filter(|&(first, _)| start > first)
            .map(|(first, last)| (first, last.min(start - 1)))
    }

    /// Breaks at overflow or manual breaks while keeping oversized and hidden tracks whole.
    fn bands<'b>(
        &'b self,
        (first, last): (u32, u32),
        scale: f64,
        breaks: &'b [u32],
    ) -> impl Iterator<Item = Band> + 'b {
        let mut indices = (first..=last).peekable();
        let mut breaks = &breaks[breaks.partition_point(|&index| index < first)..];
        let capacity = self.printable_pt / scale;
        std::iter::from_fn(move || {
            let start = indices.next()?;
            if breaks.first() == Some(&start) {
                breaks = &breaks[1..];
            }
            let repeated_titles = self.repeated_titles(start);
            let title_pt = repeated_titles.map_or(0.0, |(first, last)| {
                self.title_prefix_pt[(last - first) as usize]
            });
            let overhead = title_pt + self.heading_pt;
            let mut end = start;
            let mut size = track_size(self.tracks[start as usize]);
            while let Some(&next) = indices.peek() {
                let track = track_size(self.tracks[next as usize]);
                let next_size = size + track;
                if breaks.first() == Some(&next)
                    || (track > 0.0 && size > 0.0 && !fits_capacity(next_size + overhead, capacity))
                {
                    break;
                }
                size = next_size;
                end = next;
                let _ = indices.next();
            }
            let content_pt = size + overhead;
            Some(Band {
                range: (start, end),
                repeated_titles,
                content_pt,
                fits: fits_capacity(content_pt, capacity),
            })
        })
    }

    fn fits(&self, range: (u32, u32), scale: f64, page_limit: u32) -> bool {
        page_limit == 0
            || self
                .bands(range, scale, &[])
                .enumerate()
                .all(|(index, band)| index < page_limit as usize && band.fits)
    }
}

