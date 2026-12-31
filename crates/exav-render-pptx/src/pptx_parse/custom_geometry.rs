// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::BTreeMap;
use std::f64::consts::{FRAC_PI_2, TAU};

use exav_render_ooxml::ooxml_drawingml::GeometryPathCommand;

use crate::pptx_parse::CustomGeometryPath;
use crate::pptx_parse::drawing::{GuideValue, evaluate_guide_formula, guide_operand, standard_guide_values};
use crate::pptx_parse::fmath;
use crate::pptx_parse::xml::{ParseBudget, XmlElement};

const MAX_CUSTOM_PATH_COMMANDS: usize = 16_384;
const MAX_ARC_SEGMENTS: usize = 64;

pub(crate) fn parse_custom_geometry(
    custom: &XmlElement,
    extent: Option<(f64, f64)>,
    budget: &mut ParseBudget<'_>,
) -> Option<Vec<CustomGeometryPath>> {
    let definitions = guide_definitions(custom);
    let path_list = custom.child("pathLst")?;
    let guide_extent = extent.or_else(|| {
        path_list
            .child_elements()
            .filter(|path| path.local_name() == "path")
            .find_map(|path| {
                let width = dimension(path, "w", None)?;
                let height = dimension(path, "h", None)?;
                Some((width, height))
            })
    });
    let guides = match guide_extent {
        Some((width, height)) => guide_values(&definitions, width, height),
        None => BTreeMap::new(),
    };
    let mut paths = Vec::new();
    let available = MAX_CUSTOM_PATH_COMMANDS.min(budget.geometry_commands_left());
    let mut remaining = available;
    for path in path_list.child_elements() {
        if path.local_name() != "path" {
            continue;
        }
        let (Some(width), Some(height)) = (
            dimension(path, "w", extent.map(|size| size.0)),
            dimension(path, "h", extent.map(|size| size.1)),
        ) else {
            continue;
        };
        let mut budget_exceeded = false;
        if let Some(parsed) = parse_custom_path(
            path,
            width,
            height,
            &guides,
            &mut remaining,
            &mut budget_exceeded,
        ) && !parsed.commands.is_empty()
        {
            paths.push(parsed);
        }
        if budget_exceeded && available == budget.geometry_commands_left() {
            budget.spend_geometry_commands(available);
            return None;
        }
    }
    budget.spend_geometry_commands(available - remaining);
    (!paths.is_empty()).then_some(paths)
}

fn guide_definitions(custom: &XmlElement) -> Vec<(&str, &str)> {
    ["avLst", "gdLst"]
        .into_iter()
        .filter_map(|list| custom.child(list))
        .flat_map(|list| list.child_elements())
        .filter(|guide| guide.local_name() == "gd")
        .filter_map(|guide| Some((guide.attribute("name")?, guide.attribute("fmla")?)))
        .collect()
}

fn guide_values(
    definitions: &[(&str, &str)],
    width: f64,
    height: f64,
) -> BTreeMap<String, GuideValue> {
    let mut values = standard_guide_values((width, height));
    for (name, formula) in definitions {
        if let Some(value) = evaluate_guide_formula(formula, &values) {
            values.insert((*name).to_owned(), value);
        }
    }
    values
}

fn parse_custom_path(
    path: &XmlElement,
    width: f64,
    height: f64,
    guides: &BTreeMap<String, GuideValue>,
    remaining: &mut usize,
    budget_exceeded: &mut bool,
) -> Option<CustomGeometryPath> {
    let mut commands = Vec::new();
    let mut current = None;
    let mut start = None;
    for command in path.child_elements() {
        let Some(left) = remaining.checked_sub(1) else {
            *budget_exceeded = true;
            return None;
        };
        *remaining = left;
        let points: Vec<_> = command
            .child_elements()
            .take(4)
            .map(|point| {
                (point.local_name() == "pt").then_some(())?;
                normalized_point(
                    coordinate(point, "x", guides)?,
                    coordinate(point, "y", guides)?,
                    width,
                    height,
                )
            })
            .collect::<Option<_>>()?;
        let next = match (command.local_name(), points.as_slice()) {
            ("moveTo", &[(x, y)]) => {
                start = Some((x, y));
                GeometryPathCommand::Move { x, y }
            }
            ("lnTo", &[(x, y)]) if current.is_some() => GeometryPathCommand::Line { x, y },
            ("quadBezTo", &[(cpx, cpy), (x, y)]) if current.is_some() => {
                GeometryPathCommand::Quad { cpx, cpy, x, y }
            }
            ("cubicBezTo", &[(cp1x, cp1y), (cp2x, cp2y), (x, y)]) if current.is_some() => {
                GeometryPathCommand::Cubic {
                    cp1x,
                    cp1y,
                    cp2x,
                    cp2y,
                    x,
                    y,
                }
            }
            ("arcTo", []) => {
                let arc = arc_to_cubics(
                    command,
                    current?,
                    width,
                    height,
                    *remaining + 1,
                    guides,
                    budget_exceeded,
                )?;
                *remaining = remaining.checked_sub(arc.len().saturating_sub(1))?;
                if let Some(GeometryPathCommand::Cubic { x, y, .. }) = arc.last() {
                    current = Some((*x, *y));
                }
                commands.extend(arc);
                continue;
            }
            ("close", []) => {
                current = Some(start?);
                commands.push(GeometryPathCommand::Close);
                continue;
            }
            _ => return None,
        };
        current = match next {
            GeometryPathCommand::Move { x, y }
            | GeometryPathCommand::Line { x, y }
            | GeometryPathCommand::Quad { x, y, .. }
            | GeometryPathCommand::Cubic { x, y, .. } => Some((x, y)),
            GeometryPathCommand::Close => unreachable!(),
        };
        commands.push(next);
    }
    Some(CustomGeometryPath {
        commands,
        no_fill: path.attribute("fill") == Some("none"),
        no_stroke: matches!(path.attribute("stroke"), Some("0" | "false" | "off")),
    })
}

fn coordinate(
    element: &XmlElement,
    name: &str,
    guides: &BTreeMap<String, GuideValue>,
) -> Option<f64> {
    let value = guide_operand(element.attribute(name)?, guides)?.value;
    value.is_finite().then_some(value)
}

fn dimension(path: &XmlElement, name: &str, fallback: Option<f64>) -> Option<f64> {
    if let Some(raw) = path.attribute(name) {
        let value = raw.parse::<f64>().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        if value > 0.0 {
            return Some(value);
        }
    }
    match fallback {
        Some(value) if value.is_finite() && value > 0.0 => Some(value),
        Some(value) if value.is_finite() && value == 0.0 => Some(1.0),
        _ => None,
    }
}

fn normalized_point(x: f64, y: f64, width: f64, height: f64) -> Option<(f64, f64)> {
    let point = (x / width, y / height);
    (point.0.is_finite() && point.1.is_finite()).then_some(point)
}

fn ellipse_angle(angle: f64, rx: f64, ry: f64) -> f64 {
    let turns = (angle / TAU).floor();
    let angle = angle.rem_euclid(TAU);
    fmath::atan2(rx * fmath::sin(angle), ry * fmath::cos(angle)).rem_euclid(TAU) + turns * TAU
}

fn arc_to_cubics(
    arc: &XmlElement,
    current: (f64, f64),
    width: f64,
    height: f64,
    remaining: usize,
    guides: &BTreeMap<String, GuideValue>,
    budget_exceeded: &mut bool,
) -> Option<Vec<GeometryPathCommand>> {
    let rx = coordinate(arc, "wR", guides)?;
    let ry = coordinate(arc, "hR", guides)?;
    let start =
        (coordinate(arc, "stAng", guides)?.rem_euclid(21_600_000.0) / 60_000.0).to_radians();
    let sweep = (coordinate(arc, "swAng", guides)? / 60_000.0).to_radians();
    let remaining = remaining.min(MAX_ARC_SEGMENTS);
    if rx <= 0.0 || ry <= 0.0 || sweep.abs() > MAX_ARC_SEGMENTS as f64 * FRAC_PI_2 {
        return None;
    }
    if sweep.abs() > remaining as f64 * FRAC_PI_2 {
        *budget_exceeded = true;
        return None;
    }
    if sweep == 0.0 {
        return Some(Vec::new());
    }
    let end = ellipse_angle(start + sweep, rx, ry);
    let start = ellipse_angle(start, rx, ry);
    let sweep = end - start;
    let count = (sweep.abs() / FRAC_PI_2).ceil() as usize;
    if count == 0 || count > MAX_ARC_SEGMENTS {
        return None;
    }
    if count > remaining {
        *budget_exceeded = true;
        return None;
    }
    let (rx, ry) = normalized_point(rx, ry, width, height)?;
    let center = (
        current.0 - rx * fmath::cos(start),
        current.1 - ry * fmath::sin(start),
    );
    let step = sweep / count as f64;
    let alpha = 4.0 / 3.0 * fmath::tan(step / 4.0);
    let mut commands = Vec::with_capacity(count);
    let mut from = current;
    for index in 0..count {
        let a = start + step * index as f64;
        let b = a + step;
        let to = (center.0 + rx * fmath::cos(b), center.1 + ry * fmath::sin(b));
        let cp1 = (
            from.0 - alpha * rx * fmath::sin(a),
            from.1 + alpha * ry * fmath::cos(a),
        );
        let cp2 = (
            to.0 + alpha * rx * fmath::sin(b),
            to.1 - alpha * ry * fmath::cos(b),
        );
        if [cp1.0, cp1.1, cp2.0, cp2.1, to.0, to.1]
            .iter()
            .any(|v| !v.is_finite())
        {
            return None;
        }
        commands.push(GeometryPathCommand::Cubic {
            cp1x: cp1.0,
            cp1y: cp1.1,
            cp2x: cp2.0,
            cp2y: cp2.1,
            x: to.0,
            y: to.1,
        });
        from = to;
    }
    Some(commands)
}

