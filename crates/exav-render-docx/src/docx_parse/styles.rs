// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Style definitions and insertion-ordered `basedOn` resolution.

use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

use crate::docx_parse::formatting::{
    ParagraphFormatting, TableCellFormatting, TableFormatting, TableRowFormatting, TextFormatting,
    merge_cell_formatting, merge_paragraph_formatting, merge_row_formatting,
    merge_table_formatting, merge_text_formatting, parse_paragraph_properties,
    parse_run_properties, parse_table_cell_properties, parse_table_properties,
    parse_table_row_properties,
};
use crate::docx_parse::settings::is_valid_utf8_xml_text;
use crate::docx_parse::theme::Theme;
use crate::docx_parse::xml::{ParseBudget, ParseError, XmlElement, parse_on_off, parse_xml};

pub type StyleMap = IndexMap<String, Style>;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Style {
    pub style_id: String,
    #[serde(rename = "type")]
    pub style_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub based_on: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_priority: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semi_hidden: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unhide_when_used: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q_format: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p_pr: Option<ParagraphFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r_pr: Option<TextFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tbl_pr: Option<TableFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tr_pr: Option<TableRowFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tc_pr: Option<TableCellFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tbl_style_pr: Option<Vec<TableStyleConditional>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableStyleConditional {
    #[serde(rename = "type")]
    pub conditional_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p_pr: Option<ParagraphFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r_pr: Option<TextFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tbl_pr: Option<TableFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tr_pr: Option<TableRowFormatting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tc_pr: Option<TableCellFormatting>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DocDefaults {
    #[serde(rename = "rPr", skip_serializing_if = "Option::is_none")]
    pub r_pr: Option<TextFormatting>,
    #[serde(rename = "pPr", skip_serializing_if = "Option::is_none")]
    pub p_pr: Option<ParagraphFormatting>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatentStyles {
    pub def_locked_state: bool,
    #[serde(rename = "defUIPriority", skip_serializing_if = "Option::is_none")]
    pub def_ui_priority: Option<f64>,
    pub def_semi_hidden: bool,
    pub def_unhide_when_used: bool,
    pub def_q_format: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StyleDefinitions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_defaults: Option<DocDefaults>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latent_styles: Option<LatentStyles>,
    pub styles: Vec<Style>,
}

pub fn parse_style_definitions(
    xml: &[u8],
    theme: Option<&Theme>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<StyleDefinitions, ParseError> {
    if !is_valid_utf8_xml_text(xml) {
        return Ok(StyleDefinitions::default());
    }
    let document = parse_xml(xml, part, budget)?;
    let Some(root) = document.root() else {
        return Ok(StyleDefinitions::default());
    };
    let doc_defaults = parse_doc_defaults(root.child("w", "docDefaults"), theme);
    let latent_styles = root.child("w", "latentStyles").map(|element| LatentStyles {
        def_locked_state: element.parse_boolean_attribute(Some("w"), "defLockedState")
            == Some(true),
        def_ui_priority: element.parse_numeric_attribute(Some("w"), "defUIPriority", 1.0),
        def_semi_hidden: element.parse_boolean_attribute(Some("w"), "defSemiHidden") == Some(true),
        def_unhide_when_used: element.parse_boolean_attribute(Some("w"), "defUnhideWhenUsed")
            == Some(true),
        def_q_format: element.parse_boolean_attribute(Some("w"), "defQFormat") == Some(true),
        count: element.parse_numeric_attribute(Some("w"), "count", 1.0),
    });
    let styles = parse_style_map(Some(root), theme, part, budget)?
        .into_values()
        .collect();
    Ok(StyleDefinitions {
        doc_defaults,
        latent_styles,
        styles,
    })
}

fn parse_style_map(
    root: Option<&XmlElement>,
    theme: Option<&Theme>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<StyleMap, ParseError> {
    let mut styles = StyleMap::new();
    let Some(root) = root else { return Ok(styles) };
    for element in root.children_named("w", "style") {
        budget.charge_leaf_value(part)?;
        let style = parse_style(element, theme, part, budget)?;
        if !style.style_id.is_empty() {
            styles.insert(style.style_id.clone(), style);
        }
    }

    // Resolution uses the live map in insertion order, including cycles.
    let ids: Vec<_> = styles.keys().cloned().collect();
    for style_id in ids {
        let Some(style) = styles.get(&style_id).cloned() else {
            continue;
        };
        let resolved = resolve_style_inheritance(&style, &styles, part, budget)?;
        styles.insert(style_id, resolved);
    }
    Ok(styles)
}

fn parse_style(
    element: &XmlElement,
    theme: Option<&Theme>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Style, ParseError> {
    let default = element
        .attribute(Some("w"), "default")
        .filter(|value| !value.is_empty())
        .map(|value| parse_on_off(value) == Some(true));
    let mut style = Style {
        style_id: element
            .attribute(Some("w"), "styleId")
            .unwrap_or_default()
            .to_owned(),
        style_type: element
            .attribute(Some("w"), "type")
            .unwrap_or("paragraph")
            .to_owned(),
        name: child_attribute(element, "name", "val"),
        based_on: child_attribute(element, "basedOn", "val"),
        next: child_attribute(element, "next", "val"),
        link: child_attribute(element, "link", "val"),
        ui_priority: numeric_child(element, "uiPriority", "val"),
        hidden: boolean_child(element, "hidden"),
        semi_hidden: boolean_child(element, "semiHidden"),
        unhide_when_used: boolean_child(element, "unhideWhenUsed"),
        q_format: boolean_child(element, "qFormat"),
        default,
        personal: boolean_child(element, "personal"),
        p_pr: parse_paragraph_properties(element.child("w", "pPr"), theme),
        r_pr: parse_run_properties(element.child("w", "rPr"), theme),
        tbl_pr: parse_table_properties(element.child("w", "tblPr")),
        tr_pr: parse_table_row_properties(element.child("w", "trPr")),
        tc_pr: parse_table_cell_properties(element.child("w", "tcPr")),
        tbl_style_pr: None,
    };
    let conditional_elements: Vec<_> = element.children_named("w", "tblStylePr").collect();
    if !conditional_elements.is_empty() {
        let mut conditionals = Vec::new();
        for conditional in conditional_elements {
            budget.charge_leaf_value(part)?;
            let Some(conditional_type) = conditional
                .attribute(Some("w"), "type")
                .filter(|raw| !raw.is_empty())
            else {
                continue;
            };
            conditionals.push(TableStyleConditional {
                conditional_type: conditional_type.to_owned(),
                p_pr: parse_paragraph_properties(conditional.child("w", "pPr"), theme),
                r_pr: parse_run_properties(conditional.child("w", "rPr"), theme),
                tbl_pr: parse_table_properties(conditional.child("w", "tblPr")),
                tr_pr: parse_table_row_properties(conditional.child("w", "trPr")),
                tc_pr: parse_table_cell_properties(conditional.child("w", "tcPr")),
            });
        }
        style.tbl_style_pr = Some(conditionals);
    }
    Ok(style)
}

fn parse_doc_defaults(element: Option<&XmlElement>, theme: Option<&Theme>) -> Option<DocDefaults> {
    let element = element?;
    let value = DocDefaults {
        r_pr: parse_run_properties(
            element
                .child("w", "rPrDefault")
                .and_then(|element| element.child("w", "rPr")),
            theme,
        ),
        p_pr: parse_paragraph_properties(
            element
                .child("w", "pPrDefault")
                .and_then(|element| element.child("w", "pPr")),
            theme,
        ),
    };
    Some(value)
}

fn resolve_style_inheritance(
    style: &Style,
    styles: &StyleMap,
    part: &str,
    budget: &ParseBudget<'_>,
) -> Result<Style, ParseError> {
    let mut visited = IndexSet::new();
    let mut callers = Vec::new();
    let mut current = style;
    let mut depth = 0usize;
    let mut resolved_parent = loop {
        budget.check_nesting_depth(depth, part)?;
        if visited.contains(&current.style_id) {
            break current.clone();
        }
        visited.insert(current.style_id.clone());
        let Some(parent_id) = current.based_on.as_deref() else {
            break current.clone();
        };
        let Some(parent) = styles.get(parent_id) else {
            break current.clone();
        };
        callers.push(current.clone());
        current = parent;
        depth += 1;
    };

    while let Some(child) = callers.pop() {
        resolved_parent = merge_resolved_parent(&resolved_parent, &child);
    }
    Ok(resolved_parent)
}

fn merge_resolved_parent(parent: &Style, style: &Style) -> Style {
    let mut resolved = style.clone();
    resolved.p_pr = merge_paragraph_formatting(parent.p_pr.as_ref(), style.p_pr.as_ref());
    resolved.r_pr = merge_text_formatting(parent.r_pr.as_ref(), style.r_pr.as_ref());
    if style.style_type == "table" {
        resolved.tbl_pr = merge_table_formatting(parent.tbl_pr.as_ref(), style.tbl_pr.as_ref());
        resolved.tr_pr = merge_row_formatting(parent.tr_pr.as_ref(), style.tr_pr.as_ref());
        resolved.tc_pr = merge_cell_formatting(parent.tc_pr.as_ref(), style.tc_pr.as_ref());
        resolved.tbl_style_pr = merge_table_style_conditionals(
            parent.tbl_style_pr.as_deref(),
            style.tbl_style_pr.as_deref(),
        );
    }
    resolved
}

fn merge_table_style_conditionals(
    parent: Option<&[TableStyleConditional]>,
    child: Option<&[TableStyleConditional]>,
) -> Option<Vec<TableStyleConditional>> {
    match (parent, child) {
        (None, None) => None,
        (Some(parent), None) => Some(parent.to_vec()),
        (None, Some(child)) => Some(child.to_vec()),
        (Some(parent), Some(child)) => {
            let mut merged = parent.to_vec();
            for part in child {
                if let Some(index) = merged
                    .iter()
                    .position(|candidate| candidate.conditional_type == part.conditional_type)
                {
                    let base = merged[index].clone();
                    merged[index] = TableStyleConditional {
                        conditional_type: part.conditional_type.clone(),
                        p_pr: merge_paragraph_formatting(base.p_pr.as_ref(), part.p_pr.as_ref()),
                        r_pr: merge_text_formatting(base.r_pr.as_ref(), part.r_pr.as_ref()),
                        tbl_pr: merge_table_formatting(base.tbl_pr.as_ref(), part.tbl_pr.as_ref()),
                        tr_pr: merge_row_formatting(base.tr_pr.as_ref(), part.tr_pr.as_ref()),
                        tc_pr: merge_cell_formatting(base.tc_pr.as_ref(), part.tc_pr.as_ref()),
                    };
                } else {
                    merged.push(part.clone());
                }
            }
            Some(merged)
        }
    }
}

pub fn get_default_paragraph_style(styles: &StyleMap) -> Option<&Style> {
    styles
        .values()
        .find(|style| style.style_type == "paragraph" && style.default == Some(true))
        .or_else(|| styles.get("Normal"))
}

pub fn get_default_character_style(styles: &StyleMap) -> Option<&Style> {
    let mut found = styles
        .values()
        .enumerate()
        .take_while(|(at, _)| at % 64 != 63 || exav_render_ooxml::shim::guard::work(8))
        .map(|(_, style)| style);
    found.find(|style| style.style_type == "character" && style.default == Some(true))
}

fn child_attribute(parent: &XmlElement, child: &str, attribute: &str) -> Option<String> {
    parent
        .child("w", child)?
        .attribute(Some("w"), attribute)
        .map(str::to_owned)
}

fn numeric_child(parent: &XmlElement, child: &str, attribute: &str) -> Option<f64> {
    parent
        .child("w", child)?
        .parse_numeric_attribute(Some("w"), attribute, 1.0)
}

fn boolean_child(parent: &XmlElement, child: &str) -> Option<bool> {
    parent
        .child("w", child)
        .map(|element| element.parse_boolean("w"))
}

