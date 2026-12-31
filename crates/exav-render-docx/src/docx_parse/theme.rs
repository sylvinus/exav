// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! DrawingML theme colors and fonts.

use crate::docx_parse::settings::ThemeFontLanguage;
use crate::docx_parse::settings::is_valid_utf8_xml_text;
use crate::docx_parse::xml::{ParseBudget, ParseError, XmlElement, parse_xml};

pub use exav_render_ooxml::ooxml_drawingml::{
    ColorMap, Theme, ThemeColorScheme, ThemeFont, ThemeFontScheme, get_default_theme,
    get_major_font, get_minor_font, get_theme_color, get_theme_fonts, resolve_theme_font_ref,
};

/// Resolves an rFonts theme reference only when its theme slot names a font.
pub fn resolve_rfonts_theme_font<'a>(theme: Option<&'a Theme>, reference: &str) -> Option<&'a str> {
    let scheme = &theme?.font_scheme;
    let font = match reference.to_ascii_lowercase().as_str() {
        "majorascii" | "majorhansi" => &scheme.major_font.latin,
        "minorascii" | "minorhansi" => &scheme.minor_font.latin,
        "majoreastasia" => &scheme.major_font.ea,
        "minoreastasia" => &scheme.minor_font.ea,
        "majorbidi" => &scheme.major_font.cs,
        "minorbidi" => &scheme.minor_font.cs,
        _ => return None,
    };
    (!font.is_empty()).then_some(font.as_str())
}

pub fn parse_theme(
    xml: Option<&[u8]>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Theme, ParseError> {
    let Some(xml) = xml.filter(|value| !is_blank(value)) else {
        return Ok(Theme::default());
    };
    if !is_valid_utf8_xml_text(xml) {
        return Ok(Theme::default());
    }
    let document = parse_xml(xml, part, budget)?;
    Ok(parse_theme_element(document.root()))
}

pub fn parse_theme_element(root: Option<&XmlElement>) -> Theme {
    let Some(root) = root else {
        return Theme::default();
    };
    let theme_elements = root.child("a", "themeElements");
    Theme {
        name: root
            .attribute(Some("a"), "name")
            .unwrap_or("Office Theme")
            .to_owned(),
        color_scheme: parse_color_scheme(
            theme_elements.and_then(|element| element.child("a", "clrScheme")),
        ),
        font_scheme: parse_font_scheme(
            theme_elements.and_then(|element| element.child("a", "fontScheme")),
        ),
        color_map: ColorMap::default(),
    }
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
            .child("a", slot)
            .and_then(|slot| slot.child_elements().next())
            .and_then(parse_theme_color_element);
        if let Some(value) = value {
            colors.set(slot, value);
        }
    }
    colors
}

fn parse_theme_color_element(element: &XmlElement) -> Option<String> {
    let rgb = match element.local_name() {
        "srgbClr" => nonempty(element.attribute(Some("a"), "val")),
        "sysClr" => {
            if let Some(last_color) = nonempty(element.attribute(Some("a"), "lastClr")) {
                Some(last_color)
            } else {
                match element.attribute(Some("a"), "val") {
                    Some("windowText" | "menuText" | "captionText" | "btnText") => {
                        Some("000000".to_owned())
                    }
                    Some("window" | "menu" | "btnFace" | "btnHighlight" | "highlightText") => {
                        Some("FFFFFF".to_owned())
                    }
                    Some("highlight") => Some("0078D7".to_owned()),
                    Some("grayText") => Some("808080".to_owned()),
                    _ => None,
                }
            }
        }
        // Scheme references inside the scheme remain unresolved.
        "schemeClr" => None,
        _ => None,
    }?;
    let transforms: Vec<_> = element
        .child_elements()
        .filter_map(|child| {
            exav_render_ooxml::ooxml_drawingml::ColorTransform::from_xml(
                child.local_name(),
                child.attribute(None, "val"),
            )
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

fn parse_font_scheme(element: Option<&XmlElement>) -> ThemeFontScheme {
    let Some(element) = element else {
        return ThemeFontScheme::default();
    };
    ThemeFontScheme {
        major_font: element
            .child("a", "majorFont")
            .map(parse_theme_font)
            .unwrap_or_else(ThemeFont::default_major),
        minor_font: element
            .child("a", "minorFont")
            .map(parse_theme_font)
            .unwrap_or_else(ThemeFont::default_minor),
    }
}

fn parse_theme_font(element: &XmlElement) -> ThemeFont {
    let mut font = ThemeFont::empty();
    font.latin = typeface(element.child("a", "latin"));
    font.ea = typeface(element.child("a", "ea"));
    font.cs = typeface(element.child("a", "cs"));
    for script_font in element.children_named("a", "font") {
        let script = nonempty(script_font.attribute(Some("a"), "script"));
        let typeface = nonempty(script_font.attribute(Some("a"), "typeface"));
        if let (Some(script), Some(typeface)) = (script, typeface) {
            font.fonts.insert(script, typeface);
        }
    }
    font
}

fn typeface(element: Option<&XmlElement>) -> String {
    element
        .and_then(|element| element.attribute(Some("a"), "typeface"))
        .unwrap_or_default()
        .to_owned()
}

pub fn apply_theme_font_lang(theme: &mut Theme, language: Option<&ThemeFontLanguage>) {
    let Some(language) = language else { return };
    let east_asia_script = language
        .east_asia
        .as_deref()
        .and_then(east_asia_lang_to_script);
    let bidi_script = language.bidi.as_deref().and_then(bidi_lang_to_script);
    for font in [
        &mut theme.font_scheme.major_font,
        &mut theme.font_scheme.minor_font,
    ] {
        if font.ea.is_empty()
            && let Some(typeface) = east_asia_script.and_then(|script| font.fonts.get(script))
        {
            font.ea.clone_from(typeface);
        }
        if font.cs.is_empty()
            && let Some(typeface) = bidi_script.and_then(|script| font.fonts.get(script))
        {
            font.cs.clone_from(typeface);
        }
    }
}

fn east_asia_lang_to_script(language: &str) -> Option<&'static str> {
    let lower = language.to_ascii_lowercase();
    if lower.starts_with("ja") {
        Some("Jpan")
    } else if lower.starts_with("ko") {
        Some("Hang")
    } else if lower.starts_with("zh") {
        if lower.contains("hant")
            || lower
                .split('-')
                .any(|segment| matches!(segment, "tw" | "hk" | "mo"))
        {
            Some("Hant")
        } else {
            Some("Hans")
        }
    } else {
        None
    }
}

fn bidi_lang_to_script(language: &str) -> Option<&'static str> {
    let lower = language.to_ascii_lowercase();
    if lower.starts_with("ar") {
        Some("Arab")
    } else if lower.starts_with("he") || lower.starts_with("iw") {
        Some("Hebr")
    } else if lower.starts_with("th") {
        Some("Thai")
    } else if lower.starts_with("hi") || lower.starts_with("mr") || lower.starts_with("ne") {
        Some("Deva")
    } else {
        None
    }
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.is_empty()).map(str::to_owned)
}

fn is_blank(value: &[u8]) -> bool {
    std::str::from_utf8(value).is_ok_and(|value| value.trim().is_empty())
}

