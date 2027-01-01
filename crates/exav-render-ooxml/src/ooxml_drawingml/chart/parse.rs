// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! `c:chartSpace` parsing, generic over the host's XML element type.

use std::collections::HashSet;

mod user_shapes;

pub use user_shapes::parse_chart_user_shapes;

use super::model::{
    ChartAxes, ChartAxis, ChartDataLabels, ChartFill, ChartLabelRun, ChartLegend, ChartLine,
    ChartManualLayout, ChartMarker, ChartPlotGroup, ChartPoint, ChartPointLabel, ChartSeries,
    ChartSpace, ChartTextProperties,
};

pub const DEFAULT_SERIES_COLORS: [&str; 8] = [
    "#4472C4", "#ED7D31", "#A5A5A5", "#FFC000", "#5B9BD5", "#70AD47", "#264478", "#9E480E",
];
const MAX_DEEP_DEPTH: usize = 64;
const MAX_POINTS: usize = 100_000;
const MAX_PLOT_GROUPS: usize = 64;
const MAX_AXES: usize = 128;
/// Chart-wide, so per-vector limits cannot multiply into an unbounded parse.
const MAX_CHART_SERIES: usize = 1_024;
/// Charged per cache point read. A scatter's X cache also labels its
/// categories, and the legacy flat series clone every plot group's categories
/// and values, so a chart retains at most three times this many slots.
const MAX_CHART_POINTS: usize = 200_000;
const MAX_AXIS_IDS: usize = 16;
/// Per-series `c:dLbl` overrides, charged against the chart-wide point budget.
const MAX_POINT_LABELS: usize = 4_096;
/// `a:defRPr/@spc` in hundredths of a point, matching the shape text path.
const MAX_TEXT_SPACING_HUNDREDTHS: f64 = 400_000.0;

/// What one `c:chartSpace` may still allocate, shared across its plot groups.
struct Budget {
    series: usize,
    points: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            series: MAX_CHART_SERIES,
            points: MAX_CHART_POINTS,
        }
    }

    fn series_cap(&self) -> usize {
        self.series
    }

    fn spend_series(&mut self, used: usize) {
        self.series = self.series.saturating_sub(used);
    }

    fn point_cap(&self, requested: usize) -> usize {
        requested.min(self.points)
    }

    fn spend_points(&mut self, used: usize) {
        self.points = self.points.saturating_sub(used);
    }
}

/// Read-only XML access [`parse_chart_space`] needs. Hosts implement it for
/// their own element type, or for an adapter carrying host context such as a
/// theme, so the chart parser stays format-agnostic.
pub trait ChartXml: Sized {
    /// The local name, namespace prefix stripped: `ser` for a `<c:ser>`.
    fn local_name(&self) -> &str;
    /// The `prefix:name` attribute when `prefix` is given, falling back to the
    /// unqualified `name`; `None` looks up `name` alone.
    fn attribute(&self, prefix: Option<&str>, name: &str) -> Option<&str>;
    /// Direct child elements in document order. Text nodes never appear.
    fn child_elements(&self) -> impl Iterator<Item = &Self>;
    /// Every descendant text and CDATA node, concatenated in document order.
    fn descendant_text(&self) -> String;
    /// `#RRGGBB` for an `a:solidFill` element, resolved through the host's own
    /// theme and color modifiers.
    fn solid_fill_hex(&self) -> Option<String>;
    /// `#RRGGBB` for a theme slot such as `accent1`. `None` where the host has
    /// no theme, which falls the series palette back to Office's defaults.
    fn theme_color_hex(&self, _slot: &str) -> Option<String> {
        None
    }
}

/// Parse a `c:chartSpace` root. `None` when it carries no recognized plot.
pub fn parse_chart_space<E: ChartXml>(chart_space: &E) -> Option<ChartSpace> {
    let plot_area = first_deep(chart_space, "plotArea", 0)?;
    let chart_elements = plot_area
        .child_elements()
        .filter(|child| plot_type_for(*child).is_some())
        .take(MAX_PLOT_GROUPS)
        .collect::<Vec<_>>();
    if chart_elements.is_empty() {
        return None;
    }
    let plot_layout = parse_plot_layout(plot_area);
    let budget = &mut Budget::new();
    let mut plot_groups = chart_elements
        .iter()
        .map(|chart| parse_plot_group(*chart, budget))
        .collect::<Vec<_>>();
    // Colours come last, from what the data left of the budget, so varying
    // them can never cost a later group its values.
    for (chart, group) in chart_elements.iter().zip(&mut plot_groups) {
        if !paints_points(*chart) {
            continue;
        }
        for (element, series) in children(*chart, "ser").zip(&mut group.series) {
            if explicit_fill(element).is_none() {
                vary_point_colors(*chart, series, budget);
            }
        }
    }
    let first_type = plot_groups[0].chart_type.as_deref();
    let chart_type = match first_type {
        Some("bar" | "column" | "line" | "pie" | "doughnut") => first_type.unwrap().to_owned(),
        Some("ofPie") => "pie".to_owned(),
        _ => "line".to_owned(),
    };
    // Pinned normalization: legacy series deliberately discard every detailed
    // field except name/categories/values/color.
    let series = plot_groups
        .iter()
        .flat_map(|group| group.series.iter())
        .map(|series| ChartSeries {
            name: series.name.clone(),
            categories: series.categories.clone(),
            values: series.values.clone(),
            color: series.color.clone(),
            index: None,
            order: None,
            category_formula: None,
            value_formula: None,
            value_format: None,
            axis_ids: None,
            points: None,
            grouping: None,
            marker: None,
            smooth: None,
            x_values: None,
            bubble_sizes: None,
            data_labels: None,
            line: None,
        })
        .collect::<Vec<_>>();
    let axis_list = plot_area
        .child_elements()
        .filter(|child| matches!(child.local_name(), "catAx" | "dateAx" | "valAx" | "serAx"))
        .take(MAX_AXES)
        .map(|element| {
            let mut axis = parse_axis(element);
            if let Some(code) = linked_value_format(element, &axis, &plot_groups) {
                axis.number_format = Some(code);
            }
            axis
        })
        .collect::<Vec<_>>();
    let axes = parse_axes(plot_area, series.first());
    let title = chart_title(chart_space, 0);
    Some(ChartSpace {
        chart_type,
        title: text_from_rich_text(title),
        legend: parse_legend(chart_space),
        series,
        axes,
        plot_groups,
        axis_list: (!axis_list.is_empty()).then_some(axis_list),
        text: parse_text_properties(child(chart_space, "txPr")),
        title_text: title.and_then(parse_title_text),
        fill: parse_fill(child(chart_space, "spPr")),
        plot_layout,
        user_shapes: Vec::new(),
    })
}

/// The first `title` in document order outside every `plotArea`: axis titles
/// live in the plot area and never name the chart.
fn chart_title<E: ChartXml>(element: &E, depth: usize) -> Option<&E> {
    if depth > MAX_DEEP_DEPTH {
        return None;
    }
    match element.local_name() {
        "plotArea" => None,
        "title" => Some(element),
        _ => element
            .child_elements()
            .find_map(|node| chart_title(node, depth + 1)),
    }
}

/// `c:plotArea/c:layout/c:manualLayout`, read only when it places the inner
/// plot from the frame edges — the mode PowerPoint writes and the one this
/// layout can honour without re-deriving the axis gutters.
fn parse_plot_layout<E: ChartXml>(plot_area: &E) -> Option<ChartManualLayout> {
    let manual = child(child(plot_area, "layout")?, "manualLayout")?;
    if val_attr(child(manual, "layoutTarget")) != Some("inner") {
        return None;
    }
    for mode in ["xMode", "yMode"] {
        if val_attr(child(manual, mode)) != Some("edge") {
            return None;
        }
    }
    let read = |name: &str| {
        val_attr(child(manual, name))
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| value.is_finite())
    };
    let (x, y, w, h) = (read("x")?, read("y")?, read("w")?, read("h")?);
    (w > 0.0 && h > 0.0 && (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y))
        .then_some(ChartManualLayout { x, y, w, h })
}

fn child<'a, E: ChartXml>(parent: &'a E, local: &str) -> Option<&'a E> {
    parent
        .child_elements()
        .find(|node| node.local_name() == local)
}

fn children<'a, E: ChartXml>(parent: &'a E, local: &'a str) -> impl Iterator<Item = &'a E> {
    parent
        .child_elements()
        .filter(move |node| node.local_name() == local)
}

fn first_deep<'a, E: ChartXml>(root: &'a E, local: &str, depth: usize) -> Option<&'a E> {
    if depth > MAX_DEEP_DEPTH {
        return None;
    }
    if root.local_name() == local {
        return Some(root);
    }
    root.child_elements()
        .find_map(|node| first_deep(node, local, depth + 1))
}

fn all_deep<'a, E: ChartXml>(root: &'a E, local: &str, depth: usize, output: &mut Vec<&'a E>) {
    if depth > MAX_DEEP_DEPTH || output.len() >= MAX_POINTS {
        return;
    }
    if root.local_name() == local {
        output.push(root);
    }
    for node in root.child_elements() {
        all_deep(node, local, depth + 1, output);
        if output.len() >= MAX_POINTS {
            break;
        }
    }
}

fn val_attr<E: ChartXml>(element: Option<&E>) -> Option<&str> {
    let element = element?;
    element
        .attribute(None, "val")
        .or_else(|| element.attribute(Some("c"), "val"))
}

fn text_from_rich_text<E: ChartXml>(parent: Option<&E>) -> Option<String> {
    let parent = parent?;
    if let Some(rich) = first_deep(parent, "rich", 0) {
        let mut elements = Vec::new();
        all_deep(rich, "t", 0, &mut elements);
        let text = elements
            .into_iter()
            .map(E::descendant_text)
            .collect::<String>();
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let text = first_deep(parent, "v", 0)
        .map(|value| decode_xstring(&value.descendant_text()))
        .unwrap_or_default();
    nonempty_trimmed(&text)
}

/// `c:tx` as the runs it is made of, once it holds an `a:fld`: PowerPoint
/// recomputes a field from the point it labels and only caches the text it
/// last drew, so `[VALUE]` in the file is a stale snapshot, not the label.
fn label_runs<E: ChartXml>(parent: Option<&E>) -> Option<Vec<ChartLabelRun>> {
    let rich = first_deep(parent?, "rich", 0)?;
    let mut runs = Vec::new();
    let mut fields = false;
    for paragraph in children(rich, "p") {
        if !runs.is_empty() {
            runs.push(ChartLabelRun::Text("\n".to_owned()));
        }
        for node in paragraph.child_elements() {
            match node.local_name() {
                "fld" => {
                    fields = true;
                    runs.push(ChartLabelRun::Field(
                        node.attribute(None, "type").unwrap_or_default().to_owned(),
                    ));
                }
                "r" => runs.push(ChartLabelRun::Text(node.descendant_text())),
                _ => {}
            }
        }
    }
    fields.then_some(runs)
}

fn parse_number(raw: Option<&str>) -> Option<f64> {
    let value = raw?.trim();
    if value.is_empty() {
        return None;
    }
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok().map(|value| value as f64)
    } else if let Some(binary) = value
        .strip_prefix("0b")
        .or_else(|| value.strip_prefix("0B"))
    {
        u64::from_str_radix(binary, 2)
            .ok()
            .map(|value| value as f64)
    } else if let Some(octal) = value
        .strip_prefix("0o")
        .or_else(|| value.strip_prefix("0O"))
    {
        u64::from_str_radix(octal, 8).ok().map(|value| value as f64)
    } else {
        value.parse::<f64>().ok()
    }?;
    parsed.is_finite().then_some(parsed)
}

/// A schema `xsd:unsignedInt` index: decimal digits in `u32` range. Signed,
/// fractional, exponent and radix-prefixed forms are not indexes, so they never
/// reach a host's `as usize`.
fn parse_index(raw: Option<&str>) -> Option<f64> {
    let value = raw?.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().map(f64::from)
}

/// Places cache points at their `c:pt/@idx`. A cache is sparse — the sheet's
/// empty cells simply have no `c:pt` — so reading them in document order slid
/// every later category up against the wrong value. The cache spans no more
/// than its `c:ptCount`, and every gap slot is charged like a point, so an
/// outlying index cannot allocate past the chart's budget.
fn place_points<E: ChartXml, T: Clone>(
    cache: &E,
    entries: Vec<(usize, T)>,
    blank: &T,
    budget: &mut Budget,
) -> Vec<T> {
    let declared = parse_index(val_attr(child(cache, "ptCount"))).map(|count| count as usize);
    let Some(last) = entries
        .iter()
        .map(|(index, _)| *index)
        .filter(|index| declared.is_none_or(|count| *index < count))
        .max()
    else {
        return Vec::new();
    };
    let length = last
        .saturating_add(1)
        .min(entries.len() + budget.point_cap(MAX_POINTS))
        .min(MAX_POINTS);
    budget.spend_points(length.saturating_sub(entries.len()));
    let mut placed = vec![blank.clone(); length];
    for (index, value) in entries {
        if let Some(slot) = placed.get_mut(index) {
            *slot = value;
        }
    }
    placed
}

/// `c:pt/@idx`, falling back to the point's position when the deck omits it.
fn point_index_attr<E: ChartXml>(point: &E, position: usize) -> usize {
    point
        .attribute(None, "idx")
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(position)
}

/// Reads at most the remaining point budget from `elements`, charging every
/// child it examines so malformed ones cost as much as parsed ones.
fn take_points<'a, E: ChartXml + 'a, T>(
    elements: impl Iterator<Item = &'a E>,
    budget: &mut Budget,
    mut parse: impl FnMut(&'a E) -> Option<T>,
) -> Vec<T> {
    let mut examined = 0;
    let values = elements
        .take(budget.point_cap(MAX_POINTS))
        .filter_map(|element| {
            examined += 1;
            parse(element)
        })
        .collect::<Vec<_>>();
    budget.spend_points(examined);
    values
}

fn parse_string_cache<E: ChartXml>(parent: Option<&E>, budget: &mut Budget) -> Vec<String> {
    let Some(parent) = parent else {
        return Vec::new();
    };
    let Some(cache) = first_deep(parent, "strCache", 0)
        .or_else(|| first_deep(parent, "multiLvlStrCache", 0))
        .or_else(|| first_deep(parent, "numCache", 0))
        .or_else(|| first_deep(parent, "strLit", 0))
        .or_else(|| first_deep(parent, "numLit", 0))
    else {
        return Vec::new();
    };
    // A multi-level cache keeps its points in `c:lvl`, innermost level first.
    let points = if cache.local_name() == "multiLvlStrCache" {
        child(cache, "lvl")
            .filter(|level| child(*level, "pt").is_some())
            .unwrap_or(cache)
    } else {
        cache
    };
    let mut next = 0;
    let entries = take_points(children(points, "pt"), budget, |point| {
        let text = child(point, "v")
            .map(|value| decode_xstring(&value.descendant_text()))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let index = point_index_attr(point, next);
        next = index.saturating_add(1);
        Some((index, text))
    });
    place_points(cache, entries, &String::new(), budget)
}

fn parse_num_cache<E: ChartXml>(parent: Option<&E>, budget: &mut Budget) -> Vec<f64> {
    let Some(parent) = parent else {
        return Vec::new();
    };
    let Some(cache) = first_deep(parent, "numCache", 0).or_else(|| first_deep(parent, "numLit", 0))
    else {
        return Vec::new();
    };
    let mut next = 0;
    let entries = take_points(children(cache, "pt"), budget, |point| {
        let text = decode_xstring(&child(point, "v")?.descendant_text());
        let value = parse_number(Some(text.trim()))?;
        let index = point_index_attr(point, next);
        next = index.saturating_add(1);
        Some((index, value))
    });
    place_points(cache, entries, &f64::NAN, budget)
}

fn parse_num_cache_with_strings<E: ChartXml>(
    parent: Option<&E>,
    budget: &mut Budget,
) -> (Vec<String>, Vec<f64>) {
    let Some(parent) = parent else {
        return (Vec::new(), Vec::new());
    };
    let Some(cache) = first_deep(parent, "numCache", 0).or_else(|| first_deep(parent, "numLit", 0))
    else {
        return (Vec::new(), Vec::new());
    };
    let mut next = 0;
    let entries = take_points(children(cache, "pt"), budget, |point| {
        let text = child(point, "v")
            .map(|value| decode_xstring(&value.descendant_text()))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let number = parse_number(Some(&text)).unwrap_or(f64::NAN);
        let index = point_index_attr(point, next);
        next = index.saturating_add(1);
        Some((index, (text, number)))
    });
    let placed = place_points(cache, entries, &(String::new(), f64::NAN), budget);
    let mut strings = Vec::with_capacity(placed.len());
    let mut numbers = Vec::with_capacity(placed.len());
    for (string, number) in placed {
        strings.push(string);
        numbers.push(number);
    }
    (strings, numbers)
}

fn parse_series_name<E: ChartXml>(series: &E) -> Option<String> {
    text_from_rich_text(child(series, "tx"))
}

fn explicit_fill<E: ChartXml>(element: &E) -> Option<String> {
    child(element, "spPr")
        .and_then(|properties| first_deep(properties, "solidFill", 0))
        .and_then(E::solid_fill_hex)
}

/// A series or point the deck gives no `c:spPr` is drawn in the theme's
/// accents, cycled in order — the deck's own palette, not Office's current
/// default one.
fn accent_color<E: ChartXml>(element: &E, index: usize) -> String {
    element
        .theme_color_hex(&format!("accent{}", index % 6 + 1))
        .unwrap_or_else(|| DEFAULT_SERIES_COLORS[index % DEFAULT_SERIES_COLORS.len()].to_owned())
}

/// Office varies colors unless `c:varyColors` says `0`, including when the
/// element is missing.
fn varies_by_point<E: ChartXml>(chart: &E) -> bool {
    !matches!(val_attr(child(chart, "varyColors")), Some("0" | "false"))
}

/// Whether each point takes its own accent: every pie, and a bar group's
/// only series.
fn paints_points<E: ChartXml>(chart: &E) -> bool {
    let kind = chart.local_name().replace("3DChart", "Chart");
    varies_by_point(chart)
        && match kind.as_str() {
            "pieChart" | "doughnutChart" | "ofPieChart" => true,
            "barChart" => children(chart, "ser").take(2).count() == 1,
            _ => false,
        }
}

/// Adds an accent point for every plotted value a varied series' `c:dPt`s leave
/// out, each charged to the chart's point budget.
fn vary_point_colors<E: ChartXml>(chart: &E, series: &mut ChartSeries, budget: &mut Budget) {
    let plotted: Vec<usize> = series
        .values
        .iter()
        .enumerate()
        .filter(|(_, value)| value.is_finite())
        .map(|(index, _)| index)
        .collect();
    let points = series.points.get_or_insert_with(Vec::new);
    if points.iter().any(|point| point.index.is_none()) {
        return;
    }
    let painted: HashSet<usize> = points
        .iter()
        .filter_map(|point| point.index)
        .map(|index| index as usize)
        .collect();
    let before = points.len();
    let room = budget.point_cap(plotted.len());
    points.extend(
        plotted
            .into_iter()
            .filter(|index| !painted.contains(index))
            .take(room)
            .map(|index| ChartPoint {
                index: Some(index as f64),
                explosion: None,
                color: accent_color(chart, index),
            }),
    );
    budget.spend_points(points.len() - before);
    if points.is_empty() {
        series.points = None;
    }
}

fn parse_series<E: ChartXml>(
    chart: &E,
    grouping: Option<&str>,
    axis_ids: &[String],
    budget: &mut Budget,
) -> Vec<ChartSeries> {
    let cap = budget.series_cap();
    let varies = paints_points(chart);
    let series = children(chart, "ser")
        .enumerate()
        .take(cap)
        .map(|(index, series)| {
            let x_value = child(series, "xVal");
            let category = child(series, "cat");
            let value = child(series, "val").or_else(|| child(series, "yVal"));
            let marker = child(series, "marker");
            let marker_symbol =
                val_attr(marker.and_then(|value| child(value, "symbol"))).map(str::to_owned);
            let marker_size = parse_number(val_attr(marker.and_then(|value| child(value, "size"))));
            let marker_color = marker
                .and_then(|marker| child(marker, "spPr"))
                .and_then(|properties| first_deep(properties, "solidFill", 0))
                .and_then(E::solid_fill_hex);
            // Varied colours only replace automatic ones: a series that paints
            // itself lends that fill to every point without its own.
            let series_fill = explicit_fill(series);
            let varied = varies && series_fill.is_none();
            let points = take_points(children(series, "dPt"), budget, |point| {
                let point_index = match child(point, "idx") {
                    Some(idx) => Some(parse_index(val_attr(Some(idx)))?),
                    None => None,
                };
                Some(ChartPoint {
                    index: point_index,
                    explosion: parse_number(val_attr(child(point, "explosion"))),
                    color: explicit_fill(point)
                        .or_else(|| series_fill.clone())
                        .unwrap_or_else(|| match point_index {
                            Some(point_index) if varied => {
                                accent_color(point, point_index as usize)
                            }
                            _ => accent_color(point, index),
                        }),
                })
            });
            let uses_x_as_category = category.is_none() && x_value.is_some();
            let (categories, mut x_values) = if uses_x_as_category {
                parse_num_cache_with_strings(x_value, budget)
            } else {
                (parse_string_cache(category, budget), Vec::new())
            };
            let values = parse_num_cache(value, budget);
            if !uses_x_as_category {
                x_values = parse_num_cache(x_value, budget);
            }
            ChartSeries {
                name: parse_series_name(series),
                categories,
                values,
                color: series_fill
                    .clone()
                    .unwrap_or_else(|| accent_color(series, index)),
                index: parse_index(val_attr(child(series, "idx"))),
                order: parse_index(val_attr(child(series, "order"))),
                category_formula: child_formula(category.or(x_value)),
                value_formula: child_formula(value),
                value_format: value
                    .and_then(|element| {
                        first_deep(element, "numCache", 0)
                            .or_else(|| first_deep(element, "numLit", 0))
                    })
                    .and_then(|cache| child(cache, "formatCode"))
                    .map(|code| decode_xstring(&code.descendant_text()))
                    .filter(|code| !code.is_empty()),
                axis_ids: (!axis_ids.is_empty()).then(|| axis_ids.to_vec()),
                points: (!points.is_empty()).then_some(points),
                grouping: grouping.map(str::to_owned),
                marker: (marker_symbol.is_some()
                    || marker_size.is_some()
                    || marker_color.is_some())
                .then_some(ChartMarker {
                    symbol: marker_symbol,
                    size: marker_size,
                    color: marker_color,
                }),
                smooth: (val_attr(child(series, "smooth")) == Some("1")).then_some(true),
                x_values: (!x_values.is_empty()).then_some(x_values),
                bubble_sizes: child(series, "bubbleSize")
                    .map(|element| parse_num_cache(Some(element), budget))
                    .filter(|values| !values.is_empty()),
                data_labels: parse_data_labels(child(series, "dLbls"), budget),
                line: parse_line(child(series, "spPr")),
            }
        })
        .collect::<Vec<_>>();
    budget.spend_series(series.len());
    series
}

fn flag<E: ChartXml>(parent: &E, local: &str) -> Option<bool> {
    match val_attr(child(parent, local))? {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

/// The switches of one `c:dLbls` or `c:dLbl`, plus its `c:dLbl` overrides.
fn parse_data_labels<E: ChartXml>(
    labels: Option<&E>,
    budget: &mut Budget,
) -> Option<ChartDataLabels> {
    let labels = labels?;
    let points = take_points(children(labels, "dLbl"), budget, |point| {
        let index = match child(point, "idx") {
            Some(index) => Some(parse_index(val_attr(Some(index)))?),
            None => None,
        };
        Some(ChartPointLabel {
            index,
            text: text_from_rich_text(child(point, "tx")),
            runs: label_runs(child(point, "tx")),
            labels: label_switches(point),
        })
    });
    let mut parsed = label_switches(labels);
    parsed.points = (!points.is_empty()).then(|| {
        let mut points = points;
        points.truncate(MAX_POINT_LABELS);
        points
    });
    Some(parsed)
}

fn label_switches<E: ChartXml>(labels: &E) -> ChartDataLabels {
    ChartDataLabels {
        delete: flag(labels, "delete"),
        show_value: flag(labels, "showVal"),
        show_category_name: flag(labels, "showCatName"),
        show_series_name: flag(labels, "showSerName"),
        show_percent: flag(labels, "showPercent"),
        show_legend_key: flag(labels, "showLegendKey"),
        show_bubble_size: flag(labels, "showBubbleSize"),
        separator: child(labels, "separator")
            .map(E::descendant_text)
            .and_then(|value| (!value.is_empty()).then_some(value)),
        position: val_attr(child(labels, "dLblPos")).map(str::to_owned),
        number_format: child(labels, "numFmt")
            .and_then(|value| value.attribute(None, "formatCode"))
            .map(decode_xstring),
        source_linked: child(labels, "numFmt")
            .is_some_and(source_linked)
            .then_some(true),
        text: parse_text_properties(child(labels, "txPr")),
        points: None,
    }
}

/// Whether a `c:numFmt` defers to the format of the cells it plots.
fn source_linked<E: ChartXml>(format: &E) -> bool {
    matches!(format.attribute(None, "sourceLinked"), Some("1" | "true"))
}

/// The title's style: the first run of its `c:rich` over its `c:txPr`, because
/// a literal run overrides the paragraph default it sits under.
fn parse_title_text<E: ChartXml>(title: &E) -> Option<ChartTextProperties> {
    let base = parse_text_properties(child(title, "txPr"))
        .or_else(|| parse_text_properties(first_deep(title, "rich", 0)));
    let run = first_deep(title, "rich", 0)
        .and_then(|rich| first_deep(rich, "rPr", 0))
        .map(run_properties)
        .filter(|parsed| !parsed.is_empty());
    match (run, base) {
        (Some(run), Some(base)) => Some(run.over(&base)),
        (run, base) => run.or(base),
    }
}

/// Run properties off a `c:txPr` or a `c:rich`: the first `a:defRPr`, else the
/// first `a:rPr`, whichever the producer wrote.
fn parse_text_properties<E: ChartXml>(container: Option<&E>) -> Option<ChartTextProperties> {
    let container = container?;
    let run = first_deep(container, "defRPr", 0).or_else(|| first_deep(container, "rPr", 0))?;
    let parsed = run_properties(run);
    (!parsed.is_empty()).then_some(parsed)
}

fn run_properties<E: ChartXml>(run: &E) -> ChartTextProperties {
    ChartTextProperties {
        font: first_deep(run, "latin", 0)
            .and_then(|latin| latin.attribute(None, "typeface"))
            .and_then(nonempty_trimmed)
            .filter(|name| name.len() <= 256),
        size_pt: parse_number(run.attribute(None, "sz"))
            .filter(|size| *size > 0.0)
            .map(|size| size / 100.0),
        bold: match run.attribute(None, "b") {
            Some("1" | "true") => Some(true),
            Some("0" | "false") => Some(false),
            _ => None,
        },
        italic: match run.attribute(None, "i") {
            Some("1" | "true") => Some(true),
            Some("0" | "false") => Some(false),
            _ => None,
        },
        color: first_deep(run, "solidFill", 0).and_then(E::solid_fill_hex),
        spacing_pt: parse_number(run.attribute(None, "spc"))
            .filter(|spacing| spacing.abs() <= MAX_TEXT_SPACING_HUNDREDTHS)
            .map(|spacing| spacing / 100.0),
    }
}

fn child_formula<E: ChartXml>(parent: Option<&E>) -> Option<String> {
    let text = first_deep(parent?, "f", 0)?.descendant_text();
    nonempty_trimmed(&text)
}

fn parse_legend<E: ChartXml>(chart_space: &E) -> Option<ChartLegend> {
    let legend = first_deep(chart_space, "legend", 0)?;
    let position = match val_attr(child(legend, "legendPos")) {
        Some("l") => Some("left"),
        Some("r") => Some("right"),
        Some("t") => Some("top"),
        Some("b") => Some("bottom"),
        Some("tr") => Some("topRight"),
        _ => None,
    };
    Some(ChartLegend {
        position: position.map(str::to_owned),
        visible: true,
        // `CT_Boolean` defaults to true, so a bare `<c:overlay/>` overlays too.
        overlay: child(legend, "overlay")
            .is_some_and(|overlay| !matches!(val_attr(Some(overlay)), Some("0" | "false"))),
        text: parse_text_properties(child(legend, "txPr")),
    })
}

/// The format a source-linked value axis reads: the one its first series'
/// values were cached with. A percent-stacked axis plots shares and the x axis
/// of an x-y group plots `c:xVal`, so both keep the code they were saved with.
fn linked_value_format<E: ChartXml>(
    element: &E,
    axis: &ChartAxis,
    groups: &[ChartPlotGroup],
) -> Option<String> {
    if element.local_name() != "valAx" || !child(element, "numFmt").is_some_and(source_linked) {
        return None;
    }
    let id = axis.id.as_deref()?;
    let group = groups
        .iter()
        .find(|group| group.axis_ids.iter().any(|axis_id| axis_id == id))?;
    if group.grouping.as_deref() == Some("percentStacked")
        || (matches!(group.chart_type.as_deref(), Some("scatter" | "bubble"))
            && group.axis_ids.first().map(String::as_str) == Some(id))
    {
        return None;
    }
    group.series.first()?.value_format.clone()
}

fn parse_axis<E: ChartXml>(axis: &E) -> ChartAxis {
    let scaling = child(axis, "scaling");
    let crosses = val_attr(child(axis, "crosses"));
    ChartAxis {
        id: val_attr(child(axis, "axId")).map(str::to_owned),
        title: text_from_rich_text(child(axis, "title")),
        min: parse_number(val_attr(scaling.and_then(|value| child(value, "min")))),
        max: parse_number(val_attr(scaling.and_then(|value| child(value, "max")))),
        labels: None,
        axis_type: match axis.local_name() {
            "catAx" => "category",
            "dateAx" => "date",
            "serAx" => "series",
            _ => "value",
        }
        .to_owned(),
        position: match val_attr(child(axis, "axPos")) {
            Some("l") => Some("left"),
            Some("r") => Some("right"),
            Some("t") => Some("top"),
            Some("b") => Some("bottom"),
            _ => None,
        }
        .map(str::to_owned),
        cross_axis_id: val_attr(child(axis, "crossAx")).map(str::to_owned),
        crosses: crosses
            .filter(|value| matches!(*value, "min" | "max" | "autoZero"))
            .map(str::to_owned),
        crosses_at: parse_number(val_attr(child(axis, "crossesAt"))),
        cross_between: val_attr(child(axis, "crossBetween"))
            .filter(|value| matches!(*value, "between" | "midCat"))
            .map(str::to_owned),
        major_unit: parse_number(val_attr(child(axis, "majorUnit"))),
        minor_unit: parse_number(val_attr(child(axis, "minorUnit"))),
        logarithmic_base: parse_number(val_attr(scaling.and_then(|value| child(value, "logBase")))),
        reversed: val_attr(scaling.and_then(|value| child(value, "orientation"))) == Some("maxMin"),
        number_format: child(axis, "numFmt")
            .and_then(|value| value.attribute(None, "formatCode"))
            .map(decode_xstring),
        major_tick_mark: val_attr(child(axis, "majorTickMark")).map(str::to_owned),
        minor_tick_mark: val_attr(child(axis, "minorTickMark")).map(str::to_owned),
        tick_label_position: val_attr(child(axis, "tickLblPos")).map(str::to_owned),
        hidden: val_attr(child(axis, "delete")) == Some("1"),
        major_gridlines: child(axis, "majorGridlines").is_some(),
        minor_gridlines: child(axis, "minorGridlines").is_some(),
        major_gridline_line: parse_line(
            child(axis, "majorGridlines").and_then(|gridlines| child(gridlines, "spPr")),
        ),
        minor_gridline_line: parse_line(
            child(axis, "minorGridlines").and_then(|gridlines| child(gridlines, "spPr")),
        ),
        text: parse_text_properties(child(axis, "txPr")),
        line: parse_line(child(axis, "spPr")),
    }
}

/// The fill declared directly on a `c:spPr`, ignoring the one its `a:ln` carries.
/// A fill whose colours do not all resolve is `Unsupported`, never absent.
fn parse_fill<E: ChartXml>(properties: Option<&E>) -> Option<ChartFill> {
    let properties = properties?;
    if child(properties, "noFill").is_some() {
        return Some(ChartFill::None);
    }
    if let Some(solid) = child(properties, "solidFill") {
        return Some(
            solid
                .solid_fill_hex()
                .map_or(ChartFill::Unsupported, |color| ChartFill::Solid { color }),
        );
    }
    if let Some(gradient) = child(properties, "gradFill") {
        let colors: Option<Vec<String>> = child(gradient, "gsLst")
            .into_iter()
            .flat_map(|stops| children(stops, "gs"))
            .take(MAX_GRADIENT_STOPS)
            .map(E::solid_fill_hex)
            .collect();
        return Some(match colors {
            Some(colors) if !colors.is_empty() => ChartFill::Gradient { colors },
            _ => ChartFill::Unsupported,
        });
    }
    if let Some(pattern) = child(properties, "pattFill") {
        return Some(ChartFill::Pattern {
            foreground: child(pattern, "fgClr").and_then(E::solid_fill_hex),
            background: child(pattern, "bgClr").and_then(E::solid_fill_hex),
        });
    }
    ["blipFill", "grpFill"]
        .iter()
        .any(|fill| child(properties, fill).is_some())
        .then_some(ChartFill::Unsupported)
}

/// Stops read from one `a:gsLst`; the schema allows at most ten.
const MAX_GRADIENT_STOPS: usize = 10;

fn parse_line<E: ChartXml>(properties: Option<&E>) -> Option<ChartLine> {
    let line = child(properties?, "ln")?;
    Some(ChartLine {
        none: child(line, "noFill").is_some(),
        color: child(line, "solidFill").and_then(E::solid_fill_hex),
        width_emu: parse_number(line.attribute(None, "w")),
    })
}

fn parse_axes<E: ChartXml>(plot_area: &E, first_series: Option<&ChartSeries>) -> Option<ChartAxes> {
    let category = child(plot_area, "catAx")
        .or_else(|| child(plot_area, "dateAx"))
        .map(parse_axis);
    let value = child(plot_area, "valAx").map(parse_axis);
    let mut category = category;
    if let (Some(axis), Some(series)) = (&mut category, first_series)
        && !series.categories.is_empty()
    {
        axis.labels = Some(series.categories.clone());
    }
    (category.is_some() || value.is_some()).then_some(ChartAxes { category, value })
}

fn plot_type_for<E: ChartXml>(chart: &E) -> Option<String> {
    let local = chart.local_name().replace("3DChart", "Chart");
    let value = match local.as_str() {
        "barChart" => {
            if val_attr(child(chart, "barDir")) == Some("bar") {
                "bar"
            } else {
                "column"
            }
        }
        "lineChart" => "line",
        "pieChart" => "pie",
        "doughnutChart" => "doughnut",
        "areaChart" => "area",
        "scatterChart" => "scatter",
        "radarChart" => "radar",
        "stockChart" => "stock",
        "bubbleChart" => "bubble",
        "ofPieChart" => "ofPie",
        "surfaceChart" => "surface",
        _ => return None,
    };
    Some(value.to_owned())
}

fn parse_grouping<E: ChartXml>(chart: &E) -> Option<String> {
    match val_attr(child(chart, "grouping")) {
        Some(value @ ("stacked" | "percentStacked" | "clustered" | "standard")) => {
            Some(value.to_owned())
        }
        _ => None,
    }
}

fn parse_plot_group<E: ChartXml>(chart: &E, budget: &mut Budget) -> ChartPlotGroup {
    let grouping = parse_grouping(chart);
    let axis_ids = children(chart, "axId")
        .filter_map(|axis| {
            val_attr(Some(axis))
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
        .take(MAX_AXIS_IDS)
        .collect::<Vec<_>>();
    let series = parse_series(chart, grouping.as_deref(), &axis_ids, budget);
    ChartPlotGroup {
        chart_type: plot_type_for(chart),
        grouping: grouping.clone(),
        overlap: parse_number(val_attr(child(chart, "overlap"))),
        gap_width: parse_number(val_attr(child(chart, "gapWidth"))),
        series,
        axis_ids,
        vary_colors: varies_by_point(chart),
        first_slice_angle: parse_number(val_attr(child(chart, "firstSliceAng"))),
        hole_size: parse_number(val_attr(child(chart, "holeSize"))),
        show_data_labels: shows_data_labels(chart),
        scatter_style: val_attr(child(chart, "scatterStyle"))
            .filter(|style| {
                matches!(
                    *style,
                    "none" | "line" | "lineMarker" | "marker" | "smooth" | "smoothMarker"
                )
            })
            .map(str::to_owned),
        radar_style: val_attr(child(chart, "radarStyle"))
            .filter(|style| matches!(*style, "standard" | "marker" | "filled"))
            .map(str::to_owned),
        bubble_scale: parse_number(val_attr(child(chart, "bubbleScale"))),
        size_represents: val_attr(child(chart, "sizeRepresents"))
            .filter(|value| matches!(*value, "area" | "w"))
            .map(str::to_owned),
        wireframe: flag(chart, "wireframe"),
        hi_low_lines: child(chart, "hiLowLines").is_some(),
        up_down_bars: child(chart, "upDownBars").is_some(),
        marker: flag(chart, "marker"),
        data_labels: parse_data_labels(child(chart, "dLbls"), budget),
    }
}

/// `c:dLbls` may sit on the plot group, on a series, or on both, and either
/// placement can switch the labels back off with `c:delete`.
fn shows_data_labels<E: ChartXml>(chart: &E) -> bool {
    data_labels_visible(child(chart, "dLbls"))
        || children(chart, "ser")
            .take(MAX_CHART_SERIES)
            .any(|series| data_labels_visible(child(series, "dLbls")))
}

fn data_labels_visible<E: ChartXml>(labels: Option<&E>) -> bool {
    labels.is_some_and(|labels| val_attr(child(labels, "delete")) != Some("1"))
}

fn nonempty_trimmed(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Decode the ST_Xstring escapes a `c:v` holds: `_xHHHH_` is the character with
/// that code, and `_x005F_` escapes the underscore of a literal one.
fn decode_xstring(source: &str) -> String {
    if !source.contains("_x") && !source.contains("_X") {
        return source.to_owned();
    }
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'_'
            && matches!(bytes.get(index + 1), Some(b'x' | b'X'))
            && bytes.get(index + 6) == Some(&b'_')
            && bytes
                .get(index + 2..index + 6)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            && let Some(decoded) = u32::from_str_radix(&source[index + 2..index + 6], 16)
                .ok()
                .and_then(char::from_u32)
        {
            out.push(decoded);
            index += 7;
            continue;
        }
        let ch = source[index..].chars().next().unwrap_or('\u{0}');
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

