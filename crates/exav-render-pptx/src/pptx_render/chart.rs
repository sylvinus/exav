// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Chart plotting: shared plot ops translated into slide primitives.

use std::collections::{BTreeSet, HashMap};

use exav_render_ooxml::ooxml_drawingml::GeometryPathCommand;
use exav_render_ooxml::ooxml_drawingml::chart::{
    CHART_FONT_FAMILY, ChartSpace, PlotChart, PlotDataLabels, PlotFill, PlotFont, PlotOp, PlotRect,
    PlotSink, PlotTextAlign, PlotTextStyle, chart_aria_label, chart_data, chart_plots_no_points,
    plot_chart_into,
};
use exav_render_ooxml::ooxml_text::paragraph_scripts_with_han_fallback;

use crate::pptx_render::{Paint, Primitive, RenderError, Stroke, Transform};

type FontVisitor<'a> = dyn FnMut(&str, bool, bool, &[String]) + 'a;

/// The graphic frame a chart is drawn into.
pub(crate) struct ChartFrame<'a> {
    pub object_id: u32,
    pub shape_id: Option<&'a str>,
    pub name: &'a str,
    pub rect: PlotRect,
    pub transform: Transform,
}

/// One text op, for hosts to lay out with whatever fonts they have.
pub(crate) struct ChartText<'a> {
    pub object_id: u32,
    pub text: &'a str,
    pub x: f64,
    pub baseline_y: f64,
    pub width: f64,
    pub font: PlotFont,
    pub color: &'a str,
    pub align: PlotTextAlign,
    pub rotation_deg: f64,
}

/// The chart primitive for `space`, with at most `budget` parts. Chart text
/// naming no typeface inherits `default_font`.
pub(crate) fn chart_primitive<'a>(
    frame: ChartFrame<'_>,
    space: &'a ChartSpace,
    default_font: &'a str,
    budget: usize,
    text: &mut dyn FnMut(ChartText<'_>) -> Result<Primitive, RenderError>,
) -> Result<Primitive, RenderError> {
    let chart = plot_model_with_font(space, default_font);
    let mut primitives = Vec::new();
    let mut sink = ChartSink {
        primitives: &mut primitives,
        object_id: frame.object_id,
        text,
        error: None,
        remaining: budget,
    };
    plot_chart_into(&chart, frame.rect, &mut sink);
    if let Some(error) = sink.error {
        return Err(error);
    }
    Ok(Primitive::Chart {
        object_id: frame.object_id,
        shape_id: frame.shape_id.map(str::to_owned),
        name: frame.name.to_owned(),
        x: frame.rect.x as f32,
        y: frame.rect.y as f32,
        w: frame.rect.w as f32,
        h: frame.rect.h as f32,
        label: chart_aria_label(&chart),
        primitives,
        transform: frame.transform,
        data: chart_data(&chart).or_else(|| {
            chart_plots_no_points(&chart).then(exav_render_ooxml::ooxml_drawingml::chart::ChartData::default)
        }),
    })
}

pub(crate) fn visit_chart_fonts(
    space: &ChartSpace,
    default_font: &str,
    visit: &mut FontVisitor<'_>,
) {
    visit_chart_fonts_with_classifier(space, default_font, visit, &mut |text| {
        paragraph_scripts_with_han_fallback([text], false)
    });
}

fn visit_chart_fonts_with_classifier(
    space: &ChartSpace,
    default_font: &str,
    visit: &mut FontVisitor<'_>,
    classify: &mut dyn FnMut(&str) -> Vec<String>,
) {
    let chart = plot_model_with_font(space, default_font);
    let mut scripts = ChartScripts {
        classify,
        cache: HashMap::new(),
    };
    let mut collect = |style: PlotTextStyle<'_>, bold, scripts: &[String]| {
        let family = style
            .font
            .or(chart.text.chart.font)
            .filter(|font| !font.is_empty())
            .unwrap_or(CHART_FONT_FAMILY);
        let bold = style.bold.or(chart.text.chart.bold).unwrap_or(bold);
        let italic = style.italic.or(chart.text.chart.italic).unwrap_or(false);
        visit(family, bold, italic, scripts);
    };
    collect(PlotTextStyle::default(), false, &[]);
    if let Some(title) = chart.title.filter(|title| !title.is_empty()) {
        collect(chart.text.title, true, scripts.text(title));
    }
    let series = || {
        chart.series.iter().chain(
            chart
                .plot_groups
                .iter()
                .flat_map(|group| group.series.iter()),
        )
    };
    if chart
        .legend
        .is_some_and(|legend| legend.visible != Some(false))
    {
        collect(chart.text.legend, false, &[]);
        for name in series().filter_map(|series| series.name) {
            collect(chart.text.legend, false, scripts.text(name));
        }
    }
    for axis in &chart.axes {
        collect(axis.text, false, &[]);
        if let Some(title) = axis.title {
            collect(axis.text, false, scripts.text(title));
        }
    }
    for title in [chart.axis_titles.category, chart.axis_titles.value]
        .into_iter()
        .flatten()
    {
        collect(PlotTextStyle::default(), false, scripts.text(title));
    }
    for series in series() {
        let categories = scripts.aggregate(series.categories.iter().map(String::as_str));
        let name = scripts.aggregate(series.name);
        collect(PlotTextStyle::default(), false, &categories);
        for axis in &chart.axes {
            collect(axis.text, false, &categories);
        }
        for labels in series.labels.iter().chain(
            series
                .points
                .iter()
                .filter_map(|point| point.labels.as_ref()),
        ) {
            collect(labels.text, false, &[]);
            if labels.show_series_name {
                collect(labels.text, false, &name);
            }
            if labels.show_category_name {
                collect(labels.text, false, &categories);
            }
        }
    }
    let mut sink = ChartFontSink {
        scripts: &mut scripts,
        visit,
    };
    plot_chart_into(
        &chart,
        PlotRect {
            x: 0.0,
            y: 0.0,
            w: 960.0,
            h: 720.0,
        },
        &mut sink,
    );
}

struct ChartScripts<'a> {
    classify: &'a mut dyn FnMut(&str) -> Vec<String>,
    cache: HashMap<String, Vec<String>>,
}

impl ChartScripts<'_> {
    fn text(&mut self, text: &str) -> &[String] {
        self.cache
            .entry(text.to_owned())
            .or_insert_with(|| (self.classify)(text))
    }

    fn aggregate<'a>(&mut self, texts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let mut scripts = BTreeSet::new();
        for text in texts {
            scripts.extend(self.text(text).iter().cloned());
        }
        scripts.into_iter().collect()
    }
}

struct ChartFontSink<'a, 'b> {
    scripts: &'a mut ChartScripts<'b>,
    visit: &'a mut FontVisitor<'a>,
}

impl ChartFontSink<'_, '_> {
    fn text(&mut self, text: &str, font: &PlotFont) {
        (self.visit)(
            &font.family,
            font.weight >= 600,
            font.italic,
            self.scripts.text(text),
        );
    }
}

impl PlotSink for ChartFontSink<'_, '_> {
    fn turns_text(&self) -> bool {
        true
    }

    fn measure_text(&mut self, text: &str, font: &PlotFont) -> Option<f64> {
        self.text(text, font);
        None
    }

    fn push_op(&mut self, op: PlotOp) -> bool {
        if let PlotOp::Text { text, font, .. } = op {
            self.text(&text, &font);
        }
        true
    }
}

fn plot_model_with_font<'a>(space: &'a ChartSpace, default_font: &'a str) -> PlotChart<'a> {
    let mut chart = plot_model(space);
    if !default_font.is_empty() {
        chart.text.chart.font.get_or_insert(default_font);
    }
    chart
}

/// Supplies value labels only for legacy charts without `c:dLbls`, and leaves
/// a chart area with no `c:spPr` unfilled, as PowerPoint draws it.
fn plot_model(space: &ChartSpace) -> PlotChart<'_> {
    let mut chart = PlotChart::from(space);
    if space.fill.is_none() {
        chart.fill = Some(PlotFill::None);
    }
    for (group, plotted) in space.plot_groups.iter().zip(chart.plot_groups.iter_mut()) {
        if !group.show_data_labels {
            continue;
        }
        for (model, series) in group.series.iter().zip(plotted.series.iter_mut()) {
            if model.data_labels.is_some() || group.data_labels.is_some() {
                continue;
            }
            series.labels = Some(PlotDataLabels {
                show_value: true,
                ..PlotDataLabels::default()
            });
        }
    }
    chart
}

/// Translates plot ops into slide primitives as they are emitted. Chart parts
/// are anonymous: the chart primitive around them carries the identity.
struct ChartSink<'a> {
    primitives: &'a mut Vec<Primitive>,
    object_id: u32,
    text: &'a mut dyn FnMut(ChartText<'_>) -> Result<Primitive, RenderError>,
    error: Option<RenderError>,
    remaining: usize,
}

impl PlotSink for ChartSink<'_> {
    fn turns_text(&self) -> bool {
        true
    }

    fn accepts_more(&mut self) -> bool {
        self.remaining > 0 && self.error.is_none()
    }

    fn measure_text(&mut self, text: &str, font: &PlotFont) -> Option<f64> {
        if !self.accepts_more() {
            return None;
        }
        match (self.text)(ChartText {
            object_id: self.object_id,
            text,
            x: 0.0,
            baseline_y: 0.0,
            width: 1.0,
            font: font.clone(),
            color: "#000000",
            align: PlotTextAlign::Start,
            rotation_deg: 0.0,
        }) {
            Ok(Primitive::TextBox {
                text_shadow: None,
                lines,
                ..
            }) => lines.first().map(|line| f64::from(line.width)),
            Ok(_) => None,
            Err(error) => {
                self.error = Some(error);
                None
            }
        }
    }

    fn push_op(&mut self, op: PlotOp) -> bool {
        if self.remaining == 0 || self.error.is_some() {
            return false;
        }
        self.remaining -= 1;
        let primitive = match op {
            PlotOp::Rect { x, y, w, h, fill } => self.shape(
                x,
                y,
                w,
                h,
                "rect",
                unit_rectangle(),
                Some(Paint::Solid { color: fill }),
                None,
            ),
            PlotOp::Line {
                x1,
                y1,
                x2,
                y2,
                color,
                width,
            } => {
                let (x, w) = (x1.min(x2), (x2 - x1).abs());
                let (y, h) = (y1.min(y2), (y2 - y1).abs());
                self.shape(
                    x,
                    y,
                    w,
                    h,
                    "line",
                    vec![
                        GeometryPathCommand::Move {
                            x: fraction(x1, x, w),
                            y: fraction(y1, y, h),
                        },
                        GeometryPathCommand::Line {
                            x: fraction(x2, x, w),
                            y: fraction(y2, y, h),
                        },
                    ],
                    None,
                    Some(Stroke {
                        join: None,
                        color,
                        width: width as f32,
                        dashed: false,
                        dash_style: None,
                        paint: None,
                        head_end: None,
                        tail_end: None,
                    }),
                )
            }
            PlotOp::Path {
                x,
                y,
                w,
                h,
                commands,
                fill,
                stroke,
            } => self.shape(
                x,
                y,
                w,
                h,
                "custom",
                commands
                    .into_iter()
                    .map(|command| normalize(command, x, y, w, h))
                    .collect(),
                Some(Paint::Solid { color: fill }),
                stroke.map(|stroke| Stroke {
                    join: None,
                    color: stroke.color,
                    width: stroke.width as f32,
                    dashed: false,
                    dash_style: None,
                    paint: None,
                    head_end: None,
                    tail_end: None,
                }),
            ),
            PlotOp::Text {
                text,
                x,
                baseline_y,
                width,
                font,
                color,
                align,
                rotation_deg,
            } => {
                let request = ChartText {
                    object_id: self.object_id,
                    text: &text,
                    x,
                    baseline_y,
                    width,
                    font,
                    color: &color,
                    align,
                    rotation_deg,
                };
                match (self.text)(request) {
                    Ok(primitive) => primitive,
                    Err(error) => {
                        self.error = Some(error);
                        return false;
                    }
                }
            }
        };
        self.primitives.push(primitive);
        true
    }
}

impl ChartSink<'_> {
    #[allow(clippy::too_many_arguments)]
    fn shape(
        &self,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        geometry: &str,
        path: Vec<GeometryPathCommand>,
        fill: Option<Paint>,
        stroke: Option<Stroke>,
    ) -> Primitive {
        Primitive::Shape {
            clip: None,
            even_odd: false,
            object_id: self.object_id,
            shape_id: None,
            name: String::new(),
            x: x as f32,
            y: y as f32,
            w: w as f32,
            h: h as f32,
            geometry: geometry.to_owned(),
            path,
            geometry_fallback: false,
            adjust_values: Default::default(),
            fill,
            stroke,
            shadow: None,
            transform: Transform::default(),
        }
    }
}

fn unit_rectangle() -> Vec<GeometryPathCommand> {
    vec![
        GeometryPathCommand::Move { x: 0.0, y: 0.0 },
        GeometryPathCommand::Line { x: 1.0, y: 0.0 },
        GeometryPathCommand::Line { x: 1.0, y: 1.0 },
        GeometryPathCommand::Line { x: 0.0, y: 1.0 },
        GeometryPathCommand::Close,
    ]
}

/// Where `value` sits inside `[origin, origin + extent]`. A zero extent has no
/// inside, and painting `origin + fraction * 0` puts every point on the edge.
fn fraction(value: f64, origin: f64, extent: f64) -> f64 {
    if extent == 0.0 {
        0.0
    } else {
        (value - origin) / extent
    }
}

fn normalize(command: GeometryPathCommand, x: f64, y: f64, w: f64, h: f64) -> GeometryPathCommand {
    let px = |value| fraction(value, x, w);
    let py = |value| fraction(value, y, h);
    match command {
        GeometryPathCommand::Move { x, y } => GeometryPathCommand::Move { x: px(x), y: py(y) },
        GeometryPathCommand::Line { x, y } => GeometryPathCommand::Line { x: px(x), y: py(y) },
        GeometryPathCommand::Quad { cpx, cpy, x, y } => GeometryPathCommand::Quad {
            cpx: px(cpx),
            cpy: py(cpy),
            x: px(x),
            y: py(y),
        },
        GeometryPathCommand::Cubic {
            cp1x,
            cp1y,
            cp2x,
            cp2y,
            x,
            y,
        } => GeometryPathCommand::Cubic {
            cp1x: px(cp1x),
            cp1y: py(cp1y),
            cp2x: px(cp2x),
            cp2y: py(cp2y),
            x: px(x),
            y: py(y),
        },
        GeometryPathCommand::Close => GeometryPathCommand::Close,
    }
}

