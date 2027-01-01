// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use exav_render_ooxml::ooxml_drawingml::{PresetPathFill, preset_geometry_layers};

use crate::pptx_render::{Paint, Primitive, ShadowPath};

pub(crate) fn preset_primitives(mut primitive: Primitive) -> Vec<(Primitive, bool)> {
    if let Primitive::Shape {
        geometry,
        stroke: Some(stroke),
        ..
    } = &mut primitive
        && stroke.join.is_none()
        && matches!(
            geometry.as_str(),
            "arc"
                | "leftBrace"
                | "rightBrace"
                | "donut"
                | "bentArrow"
                | "cloud"
                | "cloudCallout"
                | "wedgeRectCallout"
                | "wedgeRoundRectCallout"
                | "ribbon2"
                | "swooshArrow"
                | "circularArrow"
                | "leftCircularArrow"
                | "curvedLeftArrow"
                | "curvedRightArrow"
                | "curvedUpArrow"
                | "curvedDownArrow"
                | "uturnArrow"
                | "foldedCorner"
                | "ellipse"
                | "roundRect"
                | "round1Rect"
                | "round2SameRect"
                | "round2DiagRect"
                | "can"
                | "blockArc"
                | "pie"
                | "chord"
                | "flowChartDelay"
                | "flowChartDocument"
                | "flowChartOnlineStorage"
                | "gear6"
                | "gear9"
                | "moon"
                | "heart"
                | "leftBracket"
                | "rightBracket"
                | "teardrop"
                | "triangle"
                | "homePlate"
                | "verticalScroll"
                | "horizontalScroll"
                | "wave"
                | "doubleWave"
                | "bevel"
                | "bracePair"
                | "bracketPair"
                | "ellipseRibbon2"
                | "flowChartOr"
                | "flowChartPunchedTape"
                | "flowChartSummingJunction"
                | "funnel"
                | "leftRightCircularArrow"
                | "leftRightRibbon"
                | "mathDivide"
                | "pieWedge"
                | "plaque"
                | "plaqueTabs"
                | "smileyFace"
                | "sun"
        )
    {
        stroke.join = Some("round".to_owned());
    }
    let Primitive::Shape {
        geometry,
        adjust_values,
        w,
        h,
        fill,
        ..
    } = &mut primitive
    else {
        return vec![(primitive, true)];
    };
    if matches!(
        geometry.as_str(),
        "bentConnector2" | "bentConnector3" | "bentConnector4" | "bentConnector5"
    ) {
        *fill = None;
        return vec![(primitive, false)];
    }
    let adjustments = adjust_values
        .iter()
        .map(|(key, value)| (key.clone(), f64::from(*value)))
        .collect();
    let Some(layers) =
        preset_geometry_layers(geometry, &adjustments, f64::from(*w) / f64::from(*h))
    else {
        return vec![(primitive, true)];
    };
    let shadow_paths = if let Primitive::Shape {
        shadow: Some(_),
        stroke,
        ..
    } = &primitive
        && layers.len() > 1
    {
        layers
            .iter()
            .map(|layer| ShadowPath {
                path: layer.commands.clone(),
                fill: layer.fill != PresetPathFill::None,
                stroke: stroke.clone().filter(|_| layer.stroke),
            })
            .collect()
    } else {
        Vec::new()
    };
    layers
        .into_iter()
        .enumerate()
        .map(|(index, layer)| {
            let mut part = primitive.clone();
            if let Primitive::Shape {
                path,
                fill,
                stroke,
                shadow,
                geometry_fallback,
                ..
            } = &mut part
            {
                *path = layer.commands;
                *geometry_fallback = false;
                if layer.fill == PresetPathFill::None {
                    *fill = None;
                } else if let Some(fill) = fill {
                    shade_fill(fill, layer.fill);
                }
                if !layer.stroke {
                    *stroke = None;
                }
                if index > 0 {
                    *shadow = None;
                } else if let Some(shadow) = shadow {
                    shadow.paths.clone_from(&shadow_paths);
                }
            }
            (part, layer.fill != PresetPathFill::None)
        })
        .collect()
}

fn shade_fill(paint: &mut Paint, mode: PresetPathFill) {
    let (factor, offset) = match mode {
        PresetPathFill::Darken => (0.6, 0.0),
        PresetPathFill::DarkenLess => (0.8, 0.0),
        PresetPathFill::LightenLess => (0.8, 51.0),
        PresetPathFill::Lighten => (0.6, 102.0),
        _ => return,
    };
    let shade = |color: &mut String| {
        let Some(hex) = color
            .strip_prefix('#')
            .filter(|hex| hex.is_ascii() && (hex.len() == 6 || hex.len() == 8))
        else {
            return;
        };
        let channels: Option<Vec<_>> = (0..3)
            .map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok())
            .collect();
        let Some(channels) = channels else {
            return;
        };
        let adjusted: Vec<_> = channels
            .into_iter()
            .map(|value| (f64::from(value) * factor + offset).round() as u8)
            .collect();
        *color = format!(
            "#{:02x}{:02x}{:02x}{}",
            adjusted[0],
            adjusted[1],
            adjusted[2],
            &hex[6..]
        );
    };
    match paint {
        Paint::Solid { color } => shade(color),
        Paint::Gradient { stops, .. } => {
            for stop in stops {
                shade(&mut stop.color);
            }
        }
    }
}

