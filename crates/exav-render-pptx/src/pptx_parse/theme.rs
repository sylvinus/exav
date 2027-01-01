// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use exav_render_ooxml::ooxml_drawingml::{
    ColorMap, Theme, ThemeColorScheme, ThemeFont, ThemeFontScheme, ThemeFormatScheme,
};

use crate::pptx_parse::drawing::{
    parse_effects, parse_fill_element, parse_outline_element, picture_fill_element,
};
use crate::pptx_parse::model::PictureFill;
use crate::pptx_parse::relationships::Relationship;
use crate::pptx_parse::xml::XmlElement;

pub(crate) fn parse_theme(root: &XmlElement) -> Theme {
    let elements = root.child("themeElements");
    Theme {
        name: root.attribute("name").unwrap_or("Office Theme").to_owned(),
        color_scheme: parse_color_scheme(elements.and_then(|value| value.child("clrScheme"))),
        font_scheme: parse_font_scheme(elements.and_then(|value| value.child("fontScheme"))),
        color_map: ColorMap::default(),
    }
}

pub(crate) fn parse_format_scheme(root: &XmlElement) -> ThemeFormatScheme {
    let Some(element) = root
        .child("themeElements")
        .and_then(|value| value.child("fmtScheme"))
    else {
        return ThemeFormatScheme::default();
    };
    ThemeFormatScheme {
        background_fills: style_list(element.child("bgFillStyleLst"), parse_fill_element),
        fills: style_list(element.child("fillStyleLst"), parse_fill_element),
        lines: style_list(element.child("lnStyleLst"), parse_outline_element),
        effects: style_list(element.child("effectStyleLst"), parse_effects),
    }
}

/// `a:bgFillStyleLst` picture entries, aligned with [`parse_format_scheme`].
pub(crate) fn parse_background_pictures(
    root: &XmlElement,
    relationships: &[Relationship],
) -> Vec<Option<PictureFill>> {
    let Some(element) = root
        .child("themeElements")
        .and_then(|value| value.child("fmtScheme"))
        .and_then(|value| value.child("bgFillStyleLst"))
    else {
        return Vec::new();
    };
    let pictures: Vec<Option<PictureFill>> = element
        .child_elements()
        .map(|fill| picture_fill_element(fill, relationships))
        .collect();
    if pictures.iter().all(Option::is_none) {
        Vec::new()
    } else {
        pictures
    }
}

/// Preserves unsupported entries as empty slots.
fn style_list<T>(
    element: Option<&XmlElement>,
    parse: impl Fn(&XmlElement) -> Option<T>,
) -> Vec<Option<T>> {
    element
        .into_iter()
        .flat_map(XmlElement::child_elements)
        .map(parse)
        .collect()
}

fn parse_color_scheme(element: Option<&XmlElement>) -> ThemeColorScheme {
    let mut colors = ThemeColorScheme::default();
    let Some(element) = element else {
        return colors;
    };
    for slot in [
        "dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5",
        "accent6", "hlink", "folHlink",
    ] {
        let value = element
            .child(slot)
            .and_then(|slot| slot.child_elements().next())
            .and_then(parse_theme_color);
        if let Some(value) = value {
            colors.set(slot, value);
        }
    }
    colors
}

fn parse_theme_color(element: &XmlElement) -> Option<String> {
    let rgb = match element.local_name() {
        "srgbClr" => element.attribute("val").map(str::to_owned),
        "sysClr" => system_color_value(element).map(str::to_owned),
        _ => None,
    }?;
    let transforms: Vec<_> = element
        .child_elements()
        .filter_map(|child| {
            exav_render_ooxml::ooxml_drawingml::ColorTransform::from_xml(child.local_name(), child.attribute("val"))
        })
        .collect();
    if transforms.is_empty() {
        Some(rgb)
    } else {
        exav_render_ooxml::ooxml_drawingml::resolve_color_value_to_hex(Some(&exav_render_ooxml::ooxml_drawingml::ColorValue {
            rgb: Some(rgb),
            transforms,
            ..Default::default()
        }))
        .map(|hex| hex.trim_start_matches('#').to_owned())
    }
}

pub(crate) fn system_color_value(element: &XmlElement) -> Option<&str> {
    let value = element.attribute("val");
    match value {
        Some("window" | "windowText") => system_color(value),
        _ => element.attribute("lastClr").or_else(|| system_color(value)),
    }
}

fn system_color(value: Option<&str>) -> Option<&'static str> {
    match value? {
        "windowText" | "menuText" | "captionText" | "btnText" => Some("000000"),
        "window" | "menu" | "btnFace" | "btnHighlight" | "highlightText" => Some("FFFFFF"),
        "highlight" => Some("0078D7"),
        "grayText" => Some("808080"),
        _ => None,
    }
}

fn parse_font_scheme(element: Option<&XmlElement>) -> ThemeFontScheme {
    let Some(element) = element else {
        return ThemeFontScheme::default();
    };
    ThemeFontScheme {
        major_font: element
            .child("majorFont")
            .map(parse_theme_font)
            .unwrap_or_else(ThemeFont::default_major),
        minor_font: element
            .child("minorFont")
            .map(parse_theme_font)
            .unwrap_or_else(ThemeFont::default_minor),
    }
}

fn parse_theme_font(element: &XmlElement) -> ThemeFont {
    let mut font = ThemeFont::empty();
    font.latin = typeface(element.child("latin"));
    font.ea = typeface(element.child("ea"));
    font.cs = typeface(element.child("cs"));
    for script_font in element.children_named("font") {
        if let (Some(script), Some(typeface)) = (
            script_font.attribute("script"),
            script_font.attribute("typeface"),
        ) {
            if typeface.len() <= 256 {
                font.fonts.insert(script.to_owned(), typeface.to_owned());
            }
        }
    }
    font
}

fn typeface(element: Option<&XmlElement>) -> String {
    element
        .and_then(|value| value.attribute("typeface"))
        .filter(|name| name.len() <= 256)
        .unwrap_or_default()
        .to_owned()
}

