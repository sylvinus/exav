// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Bounded parser for the document-wide `word/settings.xml` leaf contract.

use serde::{Deserialize, Serialize};

use crate::docx_parse::notes::{NoteProperties, parse_endnote_properties, parse_footnote_properties};
use crate::docx_parse::xml::{ParseBudget, ParseError, XmlElement, parse_xml};

pub const DEFAULT_TAB_STOP_TWIPS: f64 = 720.0;
const MAX_TAB_STOP_TWIPS: f64 = 31_680.0;
const MS_WORD_COMPAT_SETTING_URI: &str = "http://schemas.microsoft.com/office/word";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CompatibilityFlags {
    pub compatibility_mode: u8,
    pub no_leading: bool,
    pub do_not_expand_shift_return: bool,
    pub use_word97_line_break_rules: bool,
    pub balance_single_byte_double_byte_width: bool,
    #[serde(rename = "doNotUseHTMLParagraphAutoSpacing")]
    pub do_not_use_html_paragraph_auto_spacing: bool,
    pub suppress_sp_bf_after_pg_brk: bool,
    pub allow_space_of_same_style_in_table: bool,
    pub adjust_line_height_in_table: bool,
}

impl Default for CompatibilityFlags {
    fn default() -> Self {
        Self {
            compatibility_mode: 12,
            no_leading: false,
            do_not_expand_shift_return: false,
            use_word97_line_break_rules: false,
            balance_single_byte_double_byte_width: false,
            do_not_use_html_paragraph_auto_spacing: false,
            suppress_sp_bf_after_pg_brk: false,
            allow_space_of_same_style_in_table: false,
            adjust_line_height_in_table: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeFontLanguage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub east_asia: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bidi: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markup: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insertions_deletions: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatting: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentSettings {
    pub default_tab_stop: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_table_style: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub theme_font_lang: Option<ThemeFontLanguage>,
    pub compatibility_flags: CompatibilityFlags,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_fields: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub even_and_odd_headers: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track_revisions: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub do_not_track_moves: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub do_not_track_formatting: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_view: Option<RevisionView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footnote_pr: Option<NoteProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endnote_pr: Option<NoteProperties>,
}

impl Default for DocumentSettings {
    fn default() -> Self {
        Self {
            default_tab_stop: DEFAULT_TAB_STOP_TWIPS,
            default_table_style: None,
            theme_font_lang: None,
            compatibility_flags: CompatibilityFlags::default(),
            update_fields: None,
            even_and_odd_headers: None,
            track_revisions: None,
            do_not_track_moves: None,
            do_not_track_formatting: None,
            revision_view: None,
            footnote_pr: None,
            endnote_pr: None,
        }
    }
}

pub fn parse_settings(
    xml: Option<&[u8]>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<DocumentSettings, ParseError> {
    let Some(xml) = xml.filter(|value| !value.is_empty()) else {
        return Ok(DocumentSettings::default());
    };
    if !is_valid_utf8_xml_text(xml) {
        return Ok(DocumentSettings::default());
    }
    let document = parse_xml(xml, part, budget)?;
    Ok(parse_settings_element(document.root()))
}

pub(crate) fn is_valid_utf8_xml_text(xml: &[u8]) -> bool {
    !xml.contains(&0) && std::str::from_utf8(xml).is_ok()
}

pub fn parse_settings_element(root: Option<&XmlElement>) -> DocumentSettings {
    let Some(root) = root else {
        return DocumentSettings::default();
    };
    let default_tab_stop = root
        .child("w", "defaultTabStop")
        .and_then(|element| element.parse_numeric_attribute(Some("w"), "val", 1.0))
        .filter(|value| *value > 0.0 && *value <= MAX_TAB_STOP_TWIPS)
        .unwrap_or(DEFAULT_TAB_STOP_TWIPS);
    let default_table_style = nonempty_attribute(root.child("w", "defaultTableStyle"), "val");
    let theme_font_lang = root.child("w", "themeFontLang").and_then(|element| {
        let language = ThemeFontLanguage {
            east_asia: nonempty(element.attribute(Some("w"), "eastAsia")),
            bidi: nonempty(element.attribute(Some("w"), "bidi")),
        };
        (language != ThemeFontLanguage::default()).then_some(language)
    });
    let update_fields = root.child("w", "updateFields").map(boolean_element);
    let track_revisions = root.child("w", "trackRevisions").map(boolean_element);
    let do_not_track_moves = root.child("w", "doNotTrackMoves").map(boolean_element);
    let do_not_track_formatting = root.child("w", "doNotTrackFormatting").map(boolean_element);
    let revision_view = root.child("w", "revisionView").map(|element| RevisionView {
        markup: boolean_attribute(element.attribute(Some("w"), "markup")),
        comments: boolean_attribute(element.attribute(Some("w"), "comments")),
        insertions_deletions: boolean_attribute(element.attribute(Some("w"), "insDel")),
        formatting: boolean_attribute(element.attribute(Some("w"), "formatting")),
    });
    let footnote_pr = root.child("w", "footnotePr").and_then(|element| {
        let properties = parse_footnote_properties(Some(element));
        (properties != NoteProperties::default()).then_some(properties)
    });
    let endnote_pr = root.child("w", "endnotePr").and_then(|element| {
        let properties = parse_endnote_properties(Some(element));
        (properties != NoteProperties::default()).then_some(properties)
    });

    DocumentSettings {
        default_tab_stop,
        default_table_style,
        theme_font_lang,
        compatibility_flags: parse_compatibility_flags(root),
        update_fields,
        even_and_odd_headers: root.child("w", "evenAndOddHeaders").map(boolean_element),
        track_revisions,
        do_not_track_moves,
        do_not_track_formatting,
        revision_view,
        footnote_pr,
        endnote_pr,
    }
}

fn parse_compatibility_flags(root: &XmlElement) -> CompatibilityFlags {
    let Some(compatibility) = root.child("w", "compat") else {
        return CompatibilityFlags::default();
    };
    let mut flags = CompatibilityFlags {
        no_leading: compatibility
            .child("w", "noLeading")
            .is_some_and(boolean_element),
        do_not_expand_shift_return: compatibility
            .child("w", "doNotExpandShiftReturn")
            .is_some_and(boolean_element),
        use_word97_line_break_rules: compatibility
            .child("w", "useWord97LineBreakRules")
            .is_some_and(boolean_element),
        balance_single_byte_double_byte_width: compatibility
            .child("w", "balanceSingleByteDoubleByteWidth")
            .is_some_and(boolean_element),
        do_not_use_html_paragraph_auto_spacing: compatibility
            .child("w", "doNotUseHTMLParagraphAutoSpacing")
            .is_some_and(boolean_element),
        suppress_sp_bf_after_pg_brk: compatibility
            .child("w", "suppressSpBfAfterPgBrk")
            .is_some_and(boolean_element),
        allow_space_of_same_style_in_table: compatibility
            .child("w", "allowSpaceOfSameStyleInTable")
            .is_some_and(boolean_element),
        adjust_line_height_in_table: compatibility
            .child("w", "adjustLineHeightInTable")
            .is_some_and(boolean_element),
        ..CompatibilityFlags::default()
    };
    for setting in compatibility.children_named("w", "compatSetting") {
        if setting.attribute(Some("w"), "name") != Some("compatibilityMode")
            || setting.attribute(Some("w"), "uri") != Some(MS_WORD_COMPAT_SETTING_URI)
        {
            continue;
        }
        flags.compatibility_mode = clamp_compatibility_mode(setting.attribute(Some("w"), "val"));
        break;
    }
    flags
}

fn clamp_compatibility_mode(raw: Option<&str>) -> u8 {
    let Some(value) = raw.and_then(crate::docx_parse::xml::parse_javascript_integer_prefix) else {
        return 12;
    };
    if value.fract() != 0.0 || value < 11.0 {
        12
    } else {
        value.min(15.0) as u8
    }
}

fn boolean_element(element: &XmlElement) -> bool {
    element.parse_boolean("w")
}

fn boolean_attribute(value: Option<&str>) -> Option<bool> {
    value.map(|value| crate::docx_parse::xml::parse_on_off(value).unwrap_or(true))
}

fn nonempty_attribute(element: Option<&XmlElement>, name: &str) -> Option<String> {
    nonempty(element.and_then(|element| element.attribute(Some("w"), name)))
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.is_empty()).map(str::to_owned)
}

