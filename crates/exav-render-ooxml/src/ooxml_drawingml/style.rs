// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! `a:fmtScheme` style lists and the `a:fillRef`/`a:lnRef` references into them.

use serde::{Deserialize, Serialize};

use crate::ooxml_drawingml::{
    ColorValue, ShapeEffects, ShapeFill, ShapeOutline, Theme, resolve_color_value_to_hex_with_theme,
};

/// Line width applied to a style reference the theme does not define.
const DEFAULT_STYLE_LINE_WIDTH_EMU: f64 = 9_525.0;

/// First `a:fillRef` index naming `a:bgFillStyleLst` instead of `a:fillStyleLst`.
const BACKGROUND_FILL_INDEX_BASE: u32 = 1_001;

/// Theme style lists with stable, one-based slots.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeFormatScheme {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fills: Vec<Option<ShapeFill>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Option<ShapeOutline>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<Option<ShapeEffects>>,
    /// `a:bgFillStyleLst`, which `a:fillRef` indices from 1001 name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub background_fills: Vec<Option<ShapeFill>>,
}

impl ThemeFormatScheme {
    pub fn is_empty(&self) -> bool {
        self.fills.is_empty()
            && self.lines.is_empty()
            && self.effects.is_empty()
            && self.background_fills.is_empty()
    }

    fn fill(&self, index: u32) -> Option<&ShapeFill> {
        let (list, first) = if index >= BACKGROUND_FILL_INDEX_BASE {
            (&self.background_fills, BACKGROUND_FILL_INDEX_BASE)
        } else {
            (&self.fills, 1)
        };
        list.get(index.checked_sub(first)? as usize)?.as_ref()
    }

    fn line(&self, index: u32) -> Option<&ShapeOutline> {
        self.lines.get(index.checked_sub(1)? as usize)?.as_ref()
    }
}

/// A style index and its placeholder colour.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StyleReference {
    pub index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<ColorValue>,
}

/// Theme references and unsupported explicit fills.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShapeStyle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_color: Option<ColorValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill: Option<StyleReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<StyleReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<StyleReference>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fill_disabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub line_disabled: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl ShapeStyle {
    pub fn is_empty(&self) -> bool {
        self.font_color.is_none()
            && self.fill.is_none()
            && self.line.is_none()
            && self.effect.is_none()
            && !self.fill_disabled
            && !self.line_disabled
    }
}

/// Resolves a fill reference; 0 and 1000 mean no fill.
pub fn style_fill(
    scheme: &ThemeFormatScheme,
    reference: &StyleReference,
    theme: &Theme,
) -> ShapeFill {
    if matches!(reference.index, 0 | 1000) {
        return ShapeFill::named("none");
    }
    let placeholder = placeholder_color(reference, theme);
    let Some(fill) = scheme.fill(reference.index) else {
        return ShapeFill {
            fill_type: "solid".to_owned(),
            color: placeholder,
            gradient: None,
            pattern: None,
        };
    };
    let mut resolved = fill.clone();
    resolved.color = substitute_color(fill.color.as_ref(), placeholder.as_ref());
    if let Some(gradient) = &mut resolved.gradient {
        for stop in &mut gradient.stops {
            if let Some(color) = substitute_color(Some(&stop.color), placeholder.as_ref()) {
                stop.color = color;
            }
        }
    }
    resolved
}

/// Resolves `a:lnRef` against the theme. Index 0 means no outline.
pub fn style_outline(
    scheme: &ThemeFormatScheme,
    reference: &StyleReference,
    theme: &Theme,
) -> Option<ShapeOutline> {
    if reference.index == 0 {
        return None;
    }
    let placeholder = placeholder_color(reference, theme);
    let Some(outline) = scheme.line(reference.index) else {
        return Some(ShapeOutline {
            width: Some(DEFAULT_STYLE_LINE_WIDTH_EMU),
            color: placeholder,
            ..ShapeOutline::default()
        });
    };
    let mut resolved = ShapeOutline {
        width: outline.width.or(Some(DEFAULT_STYLE_LINE_WIDTH_EMU)),
        color: substitute_color(outline.color.as_ref(), placeholder.as_ref()),
        ..outline.clone()
    };
    if let Some(gradient) = &mut resolved.gradient {
        for stop in &mut gradient.stops {
            if let Some(color) = substitute_color(Some(&stop.color), placeholder.as_ref()) {
                stop.color = color;
            }
        }
    }
    Some(resolved)
}

/// Resolves `a:effectRef`; index 0 means no effects.
pub fn style_effects(
    scheme: &ThemeFormatScheme,
    reference: &StyleReference,
    theme: &Theme,
) -> Option<ShapeEffects> {
    let index = reference.index.checked_sub(1)? as usize;
    let mut effects = scheme.effects.get(index)?.as_ref()?.clone();
    if let Some(shadow) = &mut effects.outer_shadow {
        shadow.color = substitute_color(
            shadow.color.as_ref(),
            placeholder_color(reference, theme).as_ref(),
        );
    }
    Some(effects)
}

/// Resolves a `phClr` colour against the reference's colour, as a style fill does.
pub fn style_reference_color(
    value: &ColorValue,
    reference: &StyleReference,
    theme: &Theme,
) -> Option<ColorValue> {
    substitute_color(Some(value), placeholder_color(reference, theme).as_ref())
}

/// Applies reference modifiers before style modifiers.
fn placeholder_color(reference: &StyleReference, theme: &Theme) -> Option<ColorValue> {
    let color = reference.color.as_ref()?;
    if !color.transforms.is_empty() {
        let base = ColorValue {
            rgb: color.rgb.clone(),
            theme_color: color.theme_color.clone(),
            ..ColorValue::default()
        };
        let rgb = resolve_color_value_to_hex_with_theme(Some(&base), Some(theme))?;
        return Some(ColorValue {
            rgb: Some(rgb.trim_start_matches('#').to_owned()),
            theme_color: None,
            ..color.clone()
        });
    }
    let rgb = resolve_color_value_to_hex_with_theme(Some(color), Some(theme))?;
    Some(ColorValue {
        rgb: Some(rgb.trim_start_matches('#').to_owned()),
        alpha: color.alpha,
        ..ColorValue::default()
    })
}

/// Replaces the base colour while retaining style modifiers.
fn substitute_color(
    value: Option<&ColorValue>,
    placeholder: Option<&ColorValue>,
) -> Option<ColorValue> {
    let value = value?;
    if value.theme_color.as_deref() != Some("phClr") {
        return Some(value.clone());
    }
    let Some(placeholder) = placeholder else {
        return Some(value.clone());
    };
    let legacy = value.theme_tint.is_some()
        || value.theme_shade.is_some()
        || value.luminance_modulation.is_some()
        || value.luminance_offset.is_some()
        || value.saturation_modulation.is_some()
        || value.alpha.is_some();
    let placeholder = if !placeholder.transforms.is_empty() && value.transforms.is_empty() && legacy
    {
        ColorValue {
            rgb: resolve_color_value_to_hex_with_theme(Some(placeholder), None)
                .map(|hex| hex.trim_start_matches('#').to_owned()),
            alpha: Some(crate::ooxml_drawingml::resolve_color_value_alpha(placeholder)),
            ..ColorValue::default()
        }
    } else {
        placeholder.clone()
    };
    let mut transforms: Vec<_> = placeholder.drawingml_transforms().collect();
    if transforms.is_empty()
        && !value.transforms.is_empty()
        && let Some(alpha) = placeholder.alpha
    {
        transforms.push(crate::ooxml_drawingml::ColorTransform::Alpha(alpha));
    }
    transforms.extend(value.drawingml_transforms());
    Some(ColorValue {
        rgb: placeholder.rgb.clone(),
        theme_color: None,
        auto: None,
        alpha: value.alpha.or(placeholder.alpha),
        transforms,
        ..value.clone()
    })
}

