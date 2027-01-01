//! exav's own: the conditional formats that paint a value's place among the
//! others (colour scales, data bars, icon sets), ECMA-376 part 1 18.3.1 and
//! their `x14` extension. The icons are our own drawings.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError};

use exav_render_ooxml::ooxml_drawingml::GeometryPathCommand as Step;
use exav_render_ooxml::shim::guard;
use exav_render_ooxml::shim::quick_xml::events::Event;
use exav_render_ooxml::shim::quick_xml::{Reader, XmlVersion};

use super::Workbook as Book;
use crate::xlsx_model::styles::{Color, DifferentialFormat};
use crate::xlsx_model::{CellRange, CellRef, CellValue, Sheet, SheetId};
use crate::xlsx_render::geometry::GridGeometry;
use crate::xlsx_render::{CellFormats, DisplayList, DrawCmd, Rect, Viewport};

/// The plan of each sheet that was drawn, so thresholds are computed once.
pub(crate) type Cache = Mutex<HashMap<SheetId, Arc<Plan>>>;

type Rgb = [u8; 3];

pub(crate) struct Plan {
    epoch: u64,
    /// By priority, the first to apply first.
    rules: Vec<Rule>,
}

struct Rule {
    priority: u32,
    /// Shared by the rules of a group.
    areas: Arc<[CellRange]>,
    show_value: bool,
    kind: Kind,
}

enum Kind {
    /// Two or three points, a number and its colour.
    Scale(Vec<(f64, Rgb)>),
    Bar(Bar),
    Icons(Icons),
}

struct Bar {
    low: f64,
    high: f64,
    /// Fractions of the cell's width.
    shortest: f64,
    longest: f64,
    color: Rgb,
    negative: Rgb,
    gradient: bool,
    border: Option<Rgb>,
    negative_border: Option<Rgb>,
    axis: Axis,
    axis_color: Rgb,
    right_to_left: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Axis {
    Automatic,
    Middle,
    None,
}

struct Icons {
    /// From the second icon on: the number it starts at, and whether that
    /// number is in.
    starts: Vec<(f64, bool)>,
    /// The icon of each step, lowest first.
    icons: Vec<Option<(Set, usize)>>,
}

#[derive(Clone, Copy)]
enum Set {
    Arrows(usize),
    GrayArrows(usize),
    Flags,
    Lights,
    RimmedLights,
    Signs,
    Symbols,
    BareSymbols,
    RedToBlack,
    Rating(usize),
    FourLights,
    Quarters,
    Stars,
    Triangles,
    Boxes,
}

impl Set {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "3Arrows" => Self::Arrows(3),
            "4Arrows" => Self::Arrows(4),
            "5Arrows" => Self::Arrows(5),
            "3ArrowsGray" => Self::GrayArrows(3),
            "4ArrowsGray" => Self::GrayArrows(4),
            "5ArrowsGray" => Self::GrayArrows(5),
            "3Flags" => Self::Flags,
            "3TrafficLights1" => Self::Lights,
            "3TrafficLights2" => Self::RimmedLights,
            "3Signs" => Self::Signs,
            "3Symbols" => Self::Symbols,
            "3Symbols2" => Self::BareSymbols,
            "4RedToBlack" => Self::RedToBlack,
            "4Rating" => Self::Rating(4),
            "5Rating" => Self::Rating(5),
            "4TrafficLights" => Self::FourLights,
            "5Quarters" => Self::Quarters,
            "3Stars" => Self::Stars,
            "3Triangles" => Self::Triangles,
            "5Boxes" => Self::Boxes,
            _ => return None,
        })
    }
}

// XML.

#[derive(Default)]
struct Node {
    name: String,
    attributes: Vec<(String, String)>,
    children: Vec<Node>,
    text: String,
}

impl Node {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn flag(&self, name: &str, default: bool) -> bool {
        self.attribute(name)
            .map_or(default, |value| value == "1" || value == "true")
    }

    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.name == name)
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |child| child.name == name)
    }
}

/// The first element of `data`, by local names. Damaged XML has none.
fn tree(data: &[u8]) -> Option<Node> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().expand_empty_elements = true;
    let mut buffer = Vec::new();
    let mut open: Vec<Node> = Vec::new();
    loop {
        buffer.clear();
        match reader.read_event_into(&mut buffer).ok()? {
            Event::Start(e) => {
                if open.len() >= 16 || !guard::work(1) || !guard::memory(128) {
                    return None;
                }
                let mut node = Node {
                    name: String::from_utf8_lossy(e.name().local_name().as_ref()).into_owned(),
                    ..Node::default()
                };
                for attribute in e.attributes() {
                    let attribute = attribute.ok()?;
                    let value = attribute
                        .normalized_value(XmlVersion::Implicit1_0)
                        .ok()?
                        .into_owned();
                    if !guard::memory(64 + value.len() as u64) {
                        return None;
                    }
                    let key = attribute.key.local_name();
                    node.attributes
                        .push((String::from_utf8_lossy(key.as_ref()).into_owned(), value));
                }
                open.push(node);
            }
            Event::Text(text) => {
                if let Some(node) = open.last_mut() {
                    node.text.push_str(&text.xml10_content().ok()?);
                }
            }
            Event::GeneralRef(reference) => {
                if let Some(node) = open.last_mut() {
                    node.text.push(match &*reference.decode().ok()? {
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        "lt" => '<',
                        "gt" => '>',
                        _ => return None,
                    });
                }
            }
            Event::End(_) => {
                let node = open.pop()?;
                match open.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => return Some(node),
                }
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

/// The `x14:conditionalFormattings` of a sheet's part, without reading the rest.
fn extension(part: &[u8]) -> Option<&[u8]> {
    const NAME: &[u8] = b"conditionalFormattings";
    // Where the tag named at `at` starts, when it is one.
    let tag = |at: usize| {
        let from = part[at.saturating_sub(40)..at]
            .iter()
            .rposition(|&b| b == b'<')?
            + at.saturating_sub(40);
        let between = &part[from + 1..at];
        let between = between.strip_prefix(b"/").unwrap_or(between);
        (between.is_empty()
            || between
                .strip_suffix(b":")
                .is_some_and(|prefix| prefix.iter().all(u8::is_ascii_alphanumeric)))
        .then_some(from)
    };
    let last = |end: usize| {
        part[..end]
            .windows(NAME.len())
            .rposition(|window| window == NAME)
    };
    let close = last(part.len())?;
    let after = close + NAME.len();
    if part.get(after) != Some(&b'>') || part.get(tag(close)? + 1) != Some(&b'/') {
        return None;
    }
    let open = last(close)?;
    Some(&part[tag(open)?..=after])
}

// Building.

/// What a rule's numbers are read against.
struct Source<'a> {
    book: &'a Book,
    sheet: &'a Sheet,
    /// The sorted numbers of each list of areas.
    numbers: HashMap<Vec<(u32, u32, u32, u32)>, Arc<Vec<f64>>>,
}

/// Calls `each` with the stored cells of `areas` inside `rows` x `cols`.
fn cells(
    sheet: &Sheet,
    areas: &[CellRange],
    rows: &Range<u32>,
    cols: &Range<u32>,
    mut each: impl FnMut(CellRef, &crate::xlsx_model::Cell),
) -> bool {
    if rows.is_empty() || cols.is_empty() {
        return true;
    }
    for area in areas {
        if !guard::work(1) {
            return false;
        }
        let start = CellRef::new(
            area.start.row.max(rows.start),
            area.start.col.max(cols.start),
        );
        let end = CellRef::new(
            area.end.row.min(rows.end - 1),
            area.end.col.min(cols.end - 1),
        );
        if start.row > end.row || start.col > end.col {
            continue;
        }
        let mut found = sheet.cells_in_range(CellRange { start, end });
        let mut seeks = 0;
        while let Some((at, cell)) = found.next() {
            if !guard::work(found.seeks() - seeks) {
                return false;
            }
            seeks = found.seeks();
            each(at, cell);
        }
        if !guard::work(found.seeks() - seeks) {
            return false;
        }
    }
    true
}

fn number(cell: &crate::xlsx_model::Cell) -> Option<f64> {
    match cell.value {
        CellValue::Number { value } if value.is_finite() => Some(value),
        _ => None,
    }
}

impl Source<'_> {
    fn numbers(&mut self, areas: &[CellRange]) -> Option<Arc<Vec<f64>>> {
        if !guard::work(areas.len() as u64) {
            return None;
        }
        let key: Vec<_> = areas
            .iter()
            .map(|a| (a.start.row, a.start.col, a.end.row, a.end.col))
            .collect();
        if let Some(found) = self.numbers.get(&key) {
            return Some(Arc::clone(found));
        }
        let mut numbers = Vec::new();
        let mut held = guard::memory(16 * key.len() as u64);
        let all = cells(
            self.sheet,
            areas,
            &(0..u32::MAX),
            &(0..u32::MAX),
            |_, cell| {
                if let Some(value) = number(cell) {
                    held = held && guard::memory(8);
                    if held {
                        numbers.push(value);
                    }
                }
            },
        );
        if !all || !held {
            return None;
        }
        numbers.sort_unstable_by(f64::total_cmp);
        let numbers = Arc::new(numbers);
        self.numbers.insert(key, Arc::clone(&numbers));
        Some(numbers)
    }

    /// A number, or the number of the one cell `text` refers to.
    fn value(&self, text: &str) -> Option<f64> {
        let text = text.trim();
        let text = text.strip_prefix('=').unwrap_or(text);
        if let Ok(value) = text.parse::<f64>() {
            return value.is_finite().then_some(value);
        }
        let (sheet, at) = match text.rsplit_once('!') {
            Some((name, at)) => {
                let name = name
                    .strip_prefix('\'')
                    .and_then(|name| name.strip_suffix('\''))
                    .map_or_else(|| name.to_owned(), |name| name.replace("''", "'"));
                let sheets = &self.book.model.sheets;
                if !guard::work(sheets.len() as u64) {
                    return None;
                }
                (sheets.iter().find(|sheet| sheet.name == name)?, at)
            }
            None => (self.sheet, text),
        };
        number(sheet.cell(CellRef::parse_a1(at).ok()?)?)
    }

    /// The number a `cfvo` stands for among `numbers`, which are not empty.
    fn threshold(&self, cfvo: &Node, numbers: &[f64]) -> Option<f64> {
        let (low, high) = (*numbers.first()?, *numbers.last()?);
        let given = || {
            let formula = cfvo.child("f").map(|f| f.text.as_str());
            self.value(cfvo.attribute("val").or(formula)?)
        };
        let found = match cfvo.attribute("type")? {
            "min" => low,
            "max" => high,
            "autoMin" => low.min(0.0),
            "autoMax" => high.max(0.0),
            "num" | "formula" => given()?,
            "percent" => {
                let part = given()? / 100.0;
                low * (1.0 - part) + high * part
            }
            "percentile" => {
                let at = given()?.clamp(0.0, 100.0) / 100.0 * (numbers.len() - 1) as f64;
                let below = numbers[at as usize];
                let above = numbers[(at as usize + 1).min(numbers.len() - 1)];
                let part = at - at.floor();
                below * (1.0 - part) + above * part
            }
            _ => return None,
        };
        found.is_finite().then_some(found)
    }

    fn color(&self, node: &Node) -> Option<Rgb> {
        let color = if let Some(rgb) = node.attribute("rgb") {
            Color::Rgb(format!("#{}", rgb.get(rgb.len().checked_sub(6)?..)?))
        } else if let Some(theme) = node.attribute("theme") {
            Color::Theme {
                idx: theme.parse().ok()?,
                tint: node
                    .attribute("tint")
                    .and_then(|tint| tint.parse().ok())
                    .unwrap_or(0.0),
            }
        } else {
            Color::Indexed(node.attribute("indexed")?.parse().ok()?)
        };
        rgb(&self.book.model.styles.resolve_color(&color)?)
    }

    /// The rule that `node`, a `cfRule`, makes of `areas`. `more` is the
    /// extension's rule of the same id, or `node` when it is the extension's.
    fn rule(
        &mut self,
        node: &Node,
        more: Option<&Node>,
        areas: &Arc<[CellRange]>,
        priority: u32,
    ) -> Option<Rule> {
        let kind = node.attribute("type")?;
        let element = match kind {
            "colorScale" | "dataBar" | "iconSet" => node.child(kind)?,
            _ => return None,
        };
        let extended = more.and_then(|more| more.child(kind));
        let main = element;
        let element = extended.unwrap_or(main);
        let cfvos: Vec<&Node> = match element.child("cfvo") {
            Some(_) => element.all("cfvo").take(6).collect(),
            None => main.all("cfvo").take(6).collect(),
        };
        if areas.is_empty() || cfvos.len() < 2 || cfvos.len() > 5 {
            return None;
        }
        let numbers = self.numbers(areas)?;
        let thresholds: Vec<f64> = cfvos
            .iter()
            .map(|cfvo| self.threshold(cfvo, &numbers))
            .collect::<Option<_>>()?;
        let show_value = element.flag("showValue", main.flag("showValue", true));
        let kind = match kind {
            "colorScale" => {
                let colors: Vec<Rgb> = element
                    .all("color")
                    .take(4)
                    .map(|color| self.color(color))
                    .collect::<Option<_>>()?;
                if colors.len() != thresholds.len() || colors.len() > 3 {
                    return None;
                }
                Kind::Scale(thresholds.into_iter().zip(colors).collect())
            }
            "dataBar" => {
                let color_of = |name: &str| element.child(name).and_then(|c| self.color(c));
                let color = color_of("fillColor")
                    .or_else(|| main.child("color").and_then(|c| self.color(c)))
                    .unwrap_or([0x63, 0x8e, 0xc6]);
                let length = |name: &str, default: f64| {
                    element
                        .attribute(name)
                        .or_else(|| main.attribute(name))
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|v| v.is_finite())
                        .unwrap_or(default)
                        .clamp(0.0, 100.0)
                        / 100.0
                };
                let border = extended
                    .filter(|e| e.flag("border", false))
                    .map(|_| color_of("borderColor").unwrap_or(color));
                let negative = if element.flag("negativeBarColorSameAsPositive", false) {
                    color
                } else {
                    color_of("negativeFillColor").unwrap_or(if extended.is_some() {
                        [0xff, 0, 0]
                    } else {
                        color
                    })
                };
                let negative_border = border.map(|border| {
                    if element.flag("negativeBarBorderColorSameAsPositive", true) {
                        border
                    } else {
                        color_of("negativeBorderColor").unwrap_or(negative)
                    }
                });
                let axis = match (extended, element.attribute("axisPosition")) {
                    (None, _) | (_, Some("none")) => Axis::None,
                    (_, Some("middle")) => Axis::Middle,
                    _ => Axis::Automatic,
                };
                Kind::Bar(Bar {
                    low: thresholds[0],
                    high: thresholds[1],
                    shortest: length("minLength", 10.0),
                    longest: length("maxLength", 90.0),
                    color,
                    negative,
                    gradient: element.flag("gradient", true),
                    border,
                    negative_border,
                    axis,
                    axis_color: color_of("axisColor").unwrap_or([0; 3]),
                    right_to_left: element.attribute("direction") == Some("rightToLeft"),
                })
            }
            _ => {
                let name = element.attribute("iconSet").unwrap_or("3TrafficLights1");
                let count = thresholds.len();
                let mut icons: Vec<Option<(Set, usize)>> = if element.flag("custom", false) {
                    element
                        .all("cfIcon")
                        .take(count)
                        .map(|icon| {
                            let set = Set::named(icon.attribute("iconSet")?)?;
                            let id: usize = icon.attribute("iconId")?.parse().ok()?;
                            (id < 5).then_some((set, id))
                        })
                        .collect()
                } else {
                    let set = Set::named(name)?;
                    (0..count).map(|i| Some((set, i))).collect()
                };
                icons.resize_with(count, || None);
                if element.flag("reverse", false) {
                    icons.reverse();
                }
                let starts = thresholds
                    .iter()
                    .zip(&cfvos)
                    .skip(1)
                    .map(|(&at, cfvo)| (at, cfvo.flag("gte", true)))
                    .collect();
                Kind::Icons(Icons { starts, icons })
            }
        };
        Some(Rule {
            priority,
            areas: Arc::clone(areas),
            show_value,
            kind,
        })
    }
}

fn rgb(text: &str) -> Option<Rgb> {
    let hex = text.strip_prefix('#')?;
    let value = u32::from_str_radix(hex, 16).ok()?;
    let [_, r, g, b] = value.to_be_bytes();
    (hex.len() == 6).then_some([r, g, b])
}

fn areas(sqref: &str) -> Arc<[CellRange]> {
    sqref
        .split_whitespace()
        .take_while(|_| guard::work(1) && guard::memory(16))
        .filter_map(|area| CellRange::parse_a1(area).ok())
        .collect()
}

fn priority(node: &Node) -> u32 {
    node.attribute("priority")
        .and_then(|p| p.parse().ok())
        .unwrap_or(u32::MAX)
}

fn build(book: &Book, id: SheetId, sheet: &Sheet) -> Vec<Rule> {
    let part = book
        .preserved
        .origins
        .get(id.0 as usize)
        .copied()
        .flatten()
        .zip(book.source_package.as_ref())
        .and_then(|(origin, package)| {
            package.part_bytes(package.facts().source_sheet_part(origin)?)
        });
    let extended = part
        .as_deref()
        .filter(|part| guard::work(part.len() as u64 / 64))
        .and_then(extension)
        .and_then(tree);
    // The extension's rules with their areas.
    let mut others: Vec<(&Node, &str)> = Vec::new();
    for group in extended.iter().flat_map(|e| e.all("conditionalFormatting")) {
        let sqref = group.child("sqref").map_or("", |s| s.text.as_str());
        others.extend(group.all("cfRule").map(|rule| (rule, sqref)));
    }
    let by_id: HashMap<&str, &Node> = others
        .iter()
        .filter_map(|&(rule, _)| Some((rule.attribute("id")?, rule)))
        .collect();
    let mut matched = BTreeSet::new();
    let mut source = Source {
        book,
        sheet,
        numbers: HashMap::new(),
    };
    let mut rules = Vec::new();
    for group in &sheet.conditional_formats {
        let mut of_group = None;
        for rule in &group.rules {
            if !matches!(
                rule.rule_type.as_str(),
                "colorScale" | "dataBar" | "iconSet"
            ) {
                continue;
            }
            if !guard::work(1) {
                return rules;
            }
            let Some(node) = rule.raw_xml.as_deref().and_then(|x| tree(x.as_bytes())) else {
                continue;
            };
            let id = node
                .child("extLst")
                .into_iter()
                .flat_map(|list| list.all("ext"))
                .find_map(|ext| ext.child("id"))
                .map(|id| id.text.trim());
            let more = id.and_then(|id| by_id.get(id).copied());
            matched.extend(id.map(str::to_owned));
            let areas = of_group.get_or_insert_with(|| areas(&group.sqref));
            rules.extend(source.rule(&node, more, areas, rule.priority));
        }
    }
    for &(node, sqref) in &others {
        if !guard::work(1) {
            break;
        }
        if node.attribute("id").is_some_and(|id| matched.contains(id)) {
            continue;
        }
        rules.extend(source.rule(node, Some(node), &areas(sqref), priority(node)));
    }
    rules.sort_by_key(|rule| rule.priority);
    rules
}

fn plan(book: &Book, id: SheetId) -> Option<Arc<Plan>> {
    let sheet = book.model.sheets.get(id.0 as usize)?;
    let mut cache = book.marks.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(plan) = cache.get(&id).filter(|p| p.epoch == book.model_epoch) {
        return Some(Arc::clone(plan));
    }
    let plan = Arc::new(Plan {
        epoch: book.model_epoch,
        rules: build(book, id, sheet),
    });
    // A plan cut short by a limit is not kept.
    if !guard::stopped() {
        cache.insert(id, Arc::clone(&plan));
    }
    Some(plan)
}

// Colour scales.

fn mix(a: Rgb, b: Rgb, part: f64) -> Rgb {
    std::array::from_fn(|i| {
        (f64::from(a[i]) + (f64::from(b[i]) - f64::from(a[i])) * part).round() as u8
    })
}

fn hex(c: Rgb) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

/// Where `value` is from `low` to `high`, in 0 to 1.
fn place(value: f64, low: f64, high: f64) -> f64 {
    if value >= high {
        1.0
    } else if value <= low {
        0.0
    } else {
        // Halved, so that no difference overflows.
        (value / 2.0 - low / 2.0) / (high / 2.0 - low / 2.0)
    }
}

fn scale_color(points: &[(f64, Rgb)], value: f64) -> Option<Rgb> {
    let mut below = *points.first()?;
    if value <= below.0 {
        return Some(below.1);
    }
    for &point in &points[1..] {
        if value < point.0 {
            return Some(mix(below.1, point.1, place(value, below.0, point.0)));
        }
        below = point;
    }
    Some(below.1)
}

/// Adds the fills of the colour scales to the cells of `rows` x `cols` that no
/// rule has filled.
pub(crate) fn fill(
    book: &Book,
    id: SheetId,
    rows: &[Range<u32>],
    cols: &[Range<u32>],
    formats: &mut CellFormats,
) {
    let (Some(plan), Some(sheet)) = (plan(book, id), book.model.sheets.get(id.0 as usize)) else {
        return;
    };
    for rule in &plan.rules {
        let Kind::Scale(points) = &rule.kind else {
            continue;
        };
        for (rows, cols) in rows.iter().flat_map(|r| cols.iter().map(move |c| (r, c))) {
            let all = cells(sheet, &rule.areas, rows, cols, |at, cell| {
                let Some(color) = number(cell).and_then(|v| scale_color(points, v)) else {
                    return;
                };
                let format = formats
                    .entry((at.row, at.col))
                    .or_insert_with(|| Arc::new(DifferentialFormat::default()));
                if format.fill.is_none() {
                    Arc::make_mut(format).fill = Some(hex(color));
                }
            });
            if !all {
                return;
            }
        }
    }
}

// Bars and icons.

/// Draws the data bars and icons under the text of `list`, which is that of
/// `viewport`, and takes out the text of the cells that do not show it.
pub(crate) fn draw(
    book: &Book,
    id: SheetId,
    geometry: &GridGeometry,
    viewport: &Viewport,
    list: &mut DisplayList,
) {
    let (Some(plan), Some(sheet)) = (plan(book, id), book.model.sheets.get(id.0 as usize)) else {
        return;
    };
    if plan.rules.iter().all(|r| matches!(r.kind, Kind::Scale(_))) {
        return;
    }
    let (rows, cols) = geometry.viewport_range(viewport);
    // The last cell of each merged range, by its first.
    let mut merges = BTreeMap::new();
    let mut windows = vec![(rows.clone(), cols.clone())];
    for merge in &sheet.merges {
        if !guard::work(1) || !guard::memory(48) {
            break;
        }
        merges.insert((merge.start.row, merge.start.col), merge.end);
        let shows = merge.start.row < rows.end
            && merge.end.row >= rows.start
            && merge.start.col < cols.end
            && merge.end.col >= cols.start;
        if shows && !(rows.contains(&merge.start.row) && cols.contains(&merge.start.col)) {
            windows.push((
                merge.start.row..merge.start.row + 1,
                merge.start.col..merge.start.col + 1,
            ));
        }
    }
    // The first bar and the first icon set of each cell.
    let mut marks: BTreeMap<(u32, u32), Marks<'_>> = BTreeMap::new();
    'rules: for rule in &plan.rules {
        if matches!(rule.kind, Kind::Scale(_)) {
            continue;
        }
        for (rows, cols) in &windows {
            let all = cells(sheet, &rule.areas, rows, cols, |at, cell| {
                let Some(value) = number(cell) else {
                    return;
                };
                let marks = marks.entry((at.row, at.col)).or_insert(Marks {
                    value,
                    style: cell.style.unwrap_or(0),
                    bar: None,
                    icons: None,
                    hidden: false,
                });
                match &rule.kind {
                    Kind::Bar(bar) if marks.bar.is_none() => marks.bar = Some(bar),
                    Kind::Icons(icons) if marks.icons.is_none() => marks.icons = Some(icons),
                    _ => return,
                }
                marks.hidden |= !rule.show_value;
            });
            if !all {
                break 'rules;
            }
        }
    }
    let mut commands = Vec::new();
    for (&(row, col), marks) in &marks {
        let end = merges
            .get(&(row, col))
            .copied()
            .unwrap_or_else(|| CellRef::new(row, col));
        let x = geometry.col_x(col);
        let y = geometry.row_y(row);
        let cell = Rect {
            x: x - viewport.x,
            y: y - viewport.y,
            w: geometry.col_x(end.col + 1) - x,
            h: geometry.row_y(end.row + 1) - y,
        };
        if cell.w <= 0.0 || cell.h <= 0.0 {
            continue;
        }
        if !guard::work(32) || !guard::memory(2048) {
            break;
        }
        if let Some(bar) = marks.bar {
            paint_bar(bar, marks.value, cell, &mut commands);
        }
        if let Some(icons) = marks.icons {
            let step = icons
                .starts
                .iter()
                .rposition(|&(at, within)| marks.value > at || (within && marks.value == at))
                .map_or(0, |i| i + 1);
            if let Some(Some((set, icon))) = icons.icons.get(step) {
                let font = book.model.styles.font_for(marks.style);
                let points = font.and_then(|f| f.size_pt).unwrap_or(11.0) as f32;
                let size = (points * 4.0 / 3.0).min(cell.h - 2.0).min(cell.w - 2.0);
                if size >= 4.0 {
                    let mut pen = Pen {
                        x: f64::from(cell.x + 2.0),
                        y: f64::from(cell.y + (cell.h - size) / 2.0),
                        size: f64::from(size),
                        clip: cell,
                        commands: &mut commands,
                    };
                    pen.icon(*set, *icon);
                }
            }
        }
    }
    // A merged cell's text is centred on any of its cells.
    let hidden: Vec<((u32, u32), CellRef)> = merges
        .iter()
        .filter(|(first, _)| marks.get(first).is_some_and(|m| m.hidden))
        .map(|(&first, &end)| (first, end))
        .collect();
    list.commands.retain(|command| {
        let DrawCmd::Text {
            clip, chart: false, ..
        } = command
        else {
            return true;
        };
        let col = geometry.col_at_x(viewport.x + clip.x + clip.w / 2.0);
        let row = geometry.row_at_y(viewport.y + clip.y + clip.h / 2.0);
        let anchor = if guard::work(hidden.len() as u64) {
            hidden.iter().find(|((top, left), end)| {
                (*top..=end.row).contains(&row) && (*left..=end.col).contains(&col)
            })
        } else {
            None
        };
        let anchor = anchor.map_or((row, col), |&(first, _)| first);
        !marks.get(&anchor).is_some_and(|m| m.hidden)
    });
    let under = list
        .commands
        .iter()
        .position(|c| matches!(c, DrawCmd::Text { .. } | DrawCmd::Image { .. }))
        .unwrap_or(list.commands.len());
    list.commands.splice(under..under, commands);
}

struct Marks<'a> {
    value: f64,
    style: u32,
    bar: Option<&'a Bar>,
    icons: Option<&'a Icons>,
    hidden: bool,
}

fn rect(x: f32, y: f32, w: f32, h: f32, color: Rgb, clip: Rect) -> DrawCmd {
    DrawCmd::FillRect {
        x,
        y,
        w,
        h,
        color: hex(color).into(),
        clip: Some(clip),
    }
}

fn paint_bar(bar: &Bar, value: f64, cell: Rect, commands: &mut Vec<DrawCmd>) {
    let pad = (cell.h / 8.0).clamp(1.0, 2.0);
    let (left, width) = (cell.x + 2.0, cell.w - 4.0);
    let (top, height) = (cell.y + pad, cell.h - 2.0 * pad);
    if width <= 0.0 || height <= 0.0 {
        return;
    }
    let negative = value < 0.0;
    let axis = match bar.axis {
        Axis::Middle => Some(0.5),
        Axis::Automatic if bar.low < 0.0 => Some(place(0.0, bar.low, bar.high.max(0.0))),
        _ => None,
    };
    // Where the bar starts and how long it is, as fractions of the width.
    let (from, length, leftwards) = match axis {
        Some(_) if bar.axis == Axis::Automatic => {
            let low = bar.low.min(0.0);
            let high = bar.high.max(0.0);
            let zero = place(0.0, low, high);
            let at = place(value.clamp(low, high), low, high);
            (zero, (at - zero).abs() * bar.longest, negative)
        }
        Some(middle) => {
            let most = bar.low.abs().max(bar.high.abs());
            let part = if most > 0.0 {
                (value.abs() / most).min(1.0)
            } else {
                0.0
            };
            (middle, part * 0.5 * bar.longest, negative)
        }
        None => {
            let part = place(value, bar.low, bar.high);
            let length = bar.shortest + (bar.longest - bar.shortest).max(0.0) * part;
            (0.0, length, false)
        }
    };
    let mirrored = |x: f32, w: f32| {
        if bar.right_to_left {
            left + width - (x - left) - w
        } else {
            x
        }
    };
    let length = width * length as f32;
    let start = left + width * from as f32;
    let x = if leftwards { start - length } else { start };
    let color = if negative { bar.negative } else { bar.color };
    if length > 0.0 {
        if bar.gradient {
            const SLICES: u32 = 16;
            let slice = length / SLICES as f32;
            for i in 0..SLICES {
                let tip = if leftwards { SLICES - 1 - i } else { i };
                let shade = mix(
                    color,
                    [255; 3],
                    0.85 * f64::from(tip) / f64::from(SLICES - 1),
                );
                let at = x + slice * i as f32;
                // Under the next slice, so that no seam shows.
                let wide = slice + if i + 1 < SLICES { 0.5 } else { 0.0 };
                commands.push(rect(mirrored(at, wide), top, wide, height, shade, cell));
            }
        } else {
            commands.push(rect(mirrored(x, length), top, length, height, color, cell));
        }
        let border = if negative {
            bar.negative_border
        } else {
            bar.border
        };
        if let Some(border) = border {
            let x = mirrored(x, length);
            for (x, y, w, h) in [
                (x, top, length, 1.0),
                (x, top + height - 1.0, length, 1.0),
                (x, top, 1.0, height),
                (x + length - 1.0, top, 1.0, height),
            ] {
                commands.push(rect(x, y, w, h, border, cell));
            }
        }
    }
    if let Some(at) = axis {
        let at = if bar.right_to_left { 1.0 - at } else { at };
        let x = left + width * at as f32;
        commands.push(DrawCmd::Line {
            x1: x,
            y1: cell.y,
            x2: x,
            y2: cell.y + cell.h,
            width: 1.0,
            color: hex(bar.axis_color).into(),
            style: Some("dashed".into()),
            rail: None,
            clip: Some(cell),
        });
    }
}

const GREEN: Rgb = [0x3f, 0xa4, 0x5b];
const YELLOW: Rgb = [0xe8, 0xb4, 0x3a];
const RED: Rgb = [0xd5, 0x49, 0x3a];
const PINK: Rgb = [0xe8, 0x9c, 0x94];
const GRAY: Rgb = [0x80, 0x80, 0x80];
const PALE: Rgb = [0xcc, 0xcc, 0xcc];
const DARK: Rgb = [0x33, 0x33, 0x33];
const BLUE: Rgb = [0x44, 0x72, 0xc4];
const WHITE: Rgb = [0xff, 0xff, 0xff];

/// Draws in a square whose sides are 1.
struct Pen<'a> {
    x: f64,
    y: f64,
    size: f64,
    clip: Rect,
    commands: &'a mut Vec<DrawCmd>,
}

impl Pen<'_> {
    fn path(&mut self, commands: Vec<Step>, color: Rgb) {
        self.commands.push(DrawCmd::Path {
            commands,
            fill: hex(color).into(),
            stroke: None,
            clip: Some(self.clip),
        });
    }

    fn at(&self, x: f64, y: f64) -> (f64, f64) {
        (self.x + x * self.size, self.y + y * self.size)
    }

    fn polygon(&mut self, points: &[(f64, f64)], color: Rgb) {
        let mut steps: Vec<Step> = points
            .iter()
            .enumerate()
            .map(|(i, &(x, y))| {
                let (x, y) = self.at(x, y);
                if i == 0 {
                    Step::Move { x, y }
                } else {
                    Step::Line { x, y }
                }
            })
            .collect();
        steps.push(Step::Close);
        self.path(steps, color);
    }

    fn square(&mut self, x: f64, y: f64, w: f64, h: f64, color: Rgb) {
        self.polygon(&[(x, y), (x + w, y), (x + w, y + h), (x, y + h)], color);
    }

    /// The part of the circle of radius `r` around the middle that `quarters`
    /// covers, clockwise from the top.
    fn pie(&mut self, r: f64, quarters: usize, color: Rgb) {
        const K: f64 = 0.552_284_75;
        const UNIT: [(f64, f64); 4] = [(0.0, -1.0), (1.0, 0.0), (0.0, 1.0), (-1.0, 0.0)];
        let point = |x: f64, y: f64| self.at(0.5 + r * x, 0.5 + r * y);
        let (x, y) = point(0.0, -1.0);
        let mut steps = vec![Step::Move { x, y }];
        for i in 0..quarters.min(4) {
            let (a, b) = (UNIT[i], UNIT[(i + 1) % 4]);
            let (cp1x, cp1y) = point(a.0 + K * b.0, a.1 + K * b.1);
            let (cp2x, cp2y) = point(b.0 + K * a.0, b.1 + K * a.1);
            let (x, y) = point(b.0, b.1);
            steps.push(Step::Cubic {
                cp1x,
                cp1y,
                cp2x,
                cp2y,
                x,
                y,
            });
        }
        if quarters < 4 {
            let (x, y) = point(0.0, 0.0);
            steps.push(Step::Line { x, y });
        }
        steps.push(Step::Close);
        self.path(steps, color);
    }

    fn disc(&mut self, r: f64, color: Rgb) {
        self.pie(r, 4, color);
    }

    /// An arrow that points `turn` eighths of a circle clockwise from up.
    fn arrow(&mut self, turn: u32, color: Rgb) {
        let (sin, cos) = (f64::from(turn) * std::f64::consts::FRAC_PI_4).sin_cos();
        let points = [
            (0.0, -0.46),
            (0.44, 0.0),
            (0.17, 0.0),
            (0.17, 0.46),
            (-0.17, 0.46),
            (-0.17, 0.0),
            (-0.44, 0.0),
        ]
        .map(|(x, y)| (0.5 + x * cos - y * sin, 0.5 + x * sin + y * cos));
        self.polygon(&points, color);
    }

    fn star(&mut self, color: Rgb, left_half: bool) {
        let points: Vec<(f64, f64)> = (0..10)
            .map(|i| {
                let angle = f64::from(i) * std::f64::consts::PI / 5.0;
                let r = if i % 2 == 0 { 0.5 } else { 0.22 };
                (0.5 + r * angle.sin(), 0.53 - r * angle.cos())
            })
            .map(|(x, y)| (if left_half { x.min(0.5) } else { x }, y))
            .collect();
        self.polygon(&points, color);
    }

    /// A cross, an exclamation mark or a tick, for `icon` 0, 1 and 2.
    fn symbol(&mut self, icon: usize, color: Rgb) {
        match icon {
            0 => {
                self.polygon(&[(0.2, 0.32), (0.32, 0.2), (0.8, 0.68), (0.68, 0.8)], color);
                self.polygon(&[(0.68, 0.2), (0.8, 0.32), (0.32, 0.8), (0.2, 0.68)], color);
            }
            1 => {
                self.square(0.42, 0.18, 0.16, 0.42, color);
                self.square(0.42, 0.68, 0.16, 0.15, color);
            }
            _ => self.polygon(
                &[
                    (0.18, 0.52),
                    (0.3, 0.4),
                    (0.43, 0.54),
                    (0.72, 0.24),
                    (0.84, 0.36),
                    (0.43, 0.78),
                ],
                color,
            ),
        }
    }

    fn icon(&mut self, set: Set, icon: usize) {
        let traffic = |i: usize| [RED, YELLOW, GREEN][i.min(2)];
        match set {
            Set::Arrows(count) | Set::GrayArrows(count) => {
                // Eighths of a turn from up, and colours.
                let ways: &[(u32, Rgb)] = match count {
                    3 => &[(4, RED), (2, YELLOW), (0, GREEN)],
                    4 => &[(4, RED), (3, YELLOW), (1, YELLOW), (0, GREEN)],
                    _ => &[(4, RED), (3, YELLOW), (2, YELLOW), (1, YELLOW), (0, GREEN)],
                };
                if let Some(&(turn, color)) = ways.get(icon) {
                    let gray = matches!(set, Set::GrayArrows(_));
                    self.arrow(turn, if gray { GRAY } else { color });
                }
            }
            Set::Flags => {
                self.square(0.16, 0.05, 0.1, 0.9, DARK);
                self.polygon(&[(0.26, 0.08), (0.92, 0.3), (0.26, 0.55)], traffic(icon));
            }
            Set::Lights => self.disc(0.45, traffic(icon)),
            Set::RimmedLights => {
                self.square(0.03, 0.03, 0.94, 0.94, DARK);
                self.disc(0.36, traffic(icon));
            }
            Set::Signs => match icon {
                0 => self.polygon(&[(0.5, 0.0), (1.0, 0.5), (0.5, 1.0), (0.0, 0.5)], RED),
                1 => self.polygon(&[(0.5, 0.05), (1.0, 0.92), (0.0, 0.92)], YELLOW),
                _ => self.disc(0.45, GREEN),
            },
            Set::Symbols => {
                self.disc(0.48, traffic(icon));
                self.symbol(icon, WHITE);
            }
            Set::BareSymbols => self.symbol(icon, traffic(icon)),
            Set::RedToBlack => self.disc(0.45, [DARK, GRAY, PINK, RED][icon.min(3)]),
            Set::FourLights => self.disc(0.45, [DARK, RED, YELLOW, GREEN][icon.min(3)]),
            Set::Rating(count) => {
                // Four bars of rising height, of which some are lit.
                let lit = if count == 4 { icon + 1 } else { icon };
                for bar in 0..4 {
                    let height = 0.25 * (bar + 1) as f64;
                    let color = if bar < lit { BLUE } else { PALE };
                    self.square(0.25 * bar as f64 + 0.03, 1.0 - height, 0.19, height, color);
                }
            }
            Set::Quarters => {
                self.disc(0.47, DARK);
                self.disc(0.38, WHITE);
                if icon > 0 {
                    self.pie(0.38, icon.min(4), DARK);
                }
            }
            Set::Stars => {
                self.star(if icon >= 2 { YELLOW } else { PALE }, false);
                if icon == 1 {
                    self.star(YELLOW, true);
                }
            }
            Set::Triangles => match icon {
                0 => self.polygon(&[(0.05, 0.22), (0.95, 0.22), (0.5, 0.85)], RED),
                1 => self.square(0.08, 0.38, 0.84, 0.24, YELLOW),
                _ => self.polygon(&[(0.5, 0.15), (0.95, 0.78), (0.05, 0.78)], GREEN),
            },
            Set::Boxes => {
                // Lit from the lower left, row by row.
                let places = [(0.04, 0.52), (0.52, 0.52), (0.04, 0.04), (0.52, 0.04)];
                for (i, (x, y)) in places.into_iter().enumerate() {
                    let color = if i < icon { BLUE } else { PALE };
                    self.square(x, y, 0.44, 0.44, color);
                }
            }
        }
    }
}
