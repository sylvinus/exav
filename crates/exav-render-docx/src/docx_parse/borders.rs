// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Shared `CT_Border` parsing for table, paragraph, and page consumers.

use serde::{Deserialize, Serialize};

use crate::docx_parse::scalars::{ColorValue, parse_color_value};
use crate::docx_parse::xml::XmlElement;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BorderSpec {
    pub style: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<ColorValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Borders {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bottom: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub right: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inside_h: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inside_v: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub between: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bar: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tl2br: Option<BorderSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tr2bl: Option<BorderSpec>,
}

pub fn parse_border_spec(element: Option<&XmlElement>) -> Option<BorderSpec> {
    let element = element?;
    let color_value = element
        .attribute(Some("w"), "color")
        .filter(|value| !value.is_empty());
    let theme_color = element
        .attribute(Some("w"), "themeColor")
        .filter(|value| !value.is_empty());
    let theme_tint = element
        .attribute(Some("w"), "themeTint")
        .filter(|value| !value.is_empty());
    let theme_shade = element
        .attribute(Some("w"), "themeShade")
        .filter(|value| !value.is_empty());
    Some(BorderSpec {
        style: element
            .attribute(Some("w"), "val")
            .unwrap_or("none")
            .to_owned(),
        color: (color_value.is_some()
            || theme_color.is_some()
            || theme_tint.is_some()
            || theme_shade.is_some())
        .then(|| parse_color_value(color_value, theme_color, theme_tint, theme_shade)),
        size: element.parse_numeric_attribute(Some("w"), "sz", 1.0),
        space: element.parse_numeric_attribute(Some("w"), "space", 1.0),
        shadow: (element.parse_boolean_attribute(Some("w"), "shadow") == Some(true))
            .then_some(true),
        frame: (element.parse_boolean_attribute(Some("w"), "frame") == Some(true)).then_some(true),
    })
}

pub fn parse_paragraph_borders(element: Option<&XmlElement>) -> Option<Borders> {
    let element = element?;
    let borders = Borders {
        top: parse_border_spec(element.child("w", "top")),
        bottom: parse_border_spec(element.child("w", "bottom")),
        left: parse_border_spec(element.child("w", "left")),
        right: parse_border_spec(element.child("w", "right")),
        between: parse_border_spec(element.child("w", "between")),
        bar: parse_border_spec(element.child("w", "bar")),
        ..Borders::default()
    };
    (borders != Borders::default()).then_some(borders)
}

