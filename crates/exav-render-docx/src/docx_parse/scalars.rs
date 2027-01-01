// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Shared scalar property decoders used by borders and the style/run parsers.

use serde::{Deserialize, Serialize};

use crate::docx_parse::xml::XmlElement;

pub use exav_render_ooxml::ooxml_drawingml::{ColorValue, parse_color_value};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadingProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<ColorValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill: Option<ColorValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

pub fn parse_shading_properties(shading: Option<&XmlElement>) -> Option<ShadingProperties> {
    let shading = shading?;
    let mut properties = ShadingProperties::default();

    let color = shading.attribute(Some("w"), "color");
    if let Some(color) = color.filter(|value| !value.is_empty()) {
        properties.color = Some(ColorValue::from_attribute(color));
    }
    if let Some(theme_color) = shading
        .attribute(Some("w"), "themeColor")
        .filter(|value| !value.is_empty())
    {
        let value = properties.color.get_or_insert_with(ColorValue::default);
        value.theme_color = Some(theme_color.to_owned());
        value.theme_tint = shading.attribute(Some("w"), "themeTint").map(str::to_owned);
        value.theme_shade = shading
            .attribute(Some("w"), "themeShade")
            .map(str::to_owned);
    }

    let fill = shading.attribute(Some("w"), "fill");
    if let Some(fill) = fill.filter(|value| !value.is_empty()) {
        properties.fill = Some(ColorValue::from_attribute(fill));
    }
    if let Some(theme_fill) = shading
        .attribute(Some("w"), "themeFill")
        .filter(|value| !value.is_empty())
    {
        properties
            .fill
            .get_or_insert_with(ColorValue::default)
            .theme_color = Some(theme_fill.to_owned());
    }
    if let (Some(theme_tint), Some(value)) = (
        shading
            .attribute(Some("w"), "themeFillTint")
            .filter(|value| !value.is_empty()),
        properties.fill.as_mut(),
    ) {
        value.theme_tint = Some(theme_tint.to_owned());
    }
    if let (Some(theme_shade), Some(value)) = (
        shading
            .attribute(Some("w"), "themeFillShade")
            .filter(|value| !value.is_empty()),
        properties.fill.as_mut(),
    ) {
        value.theme_shade = Some(theme_shade.to_owned());
    }
    properties.pattern = shading
        .attribute(Some("w"), "val")
        .filter(|value| !value.is_empty())
        .map(str::to_owned);

    (properties != ShadingProperties::default()).then_some(properties)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnderlineValue {
    pub style: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<ColorValue>,
}

pub fn parse_underline(element: Option<&XmlElement>) -> Option<UnderlineValue> {
    let element = element?;
    let style = element.attribute(Some("w"), "val")?;
    if style.is_empty() {
        return None;
    }
    let rgb = element.attribute(Some("w"), "color");
    let theme_color = element.attribute(Some("w"), "themeColor");
    let color = (rgb.is_some() || theme_color.is_some()).then(|| {
        parse_color_value(
            rgb,
            theme_color,
            element.attribute(Some("w"), "themeTint"),
            element.attribute(Some("w"), "themeShade"),
        )
    });
    Some(UnderlineValue {
        style: style.to_owned(),
        color,
    })
}

