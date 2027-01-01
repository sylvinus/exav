// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

pub fn region_layout_request(package: &Value, page_gap: f64) -> Value {
    let mut request = raw_request(package, page_gap);
    integral_numbers(&mut request);
    request
}

/// The measurement settings the product measures with, before the host adds its `fontChains`.
pub fn measurement(package: &Value) -> Value {
    let flags = &package["settings"]["compatibilityFlags"];
    let flag = |name: &str, default: Value| -> Value {
        flags
            .get(name)
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or(default)
    };
    let mut measurement = json!({
        "defaults": {"fontSize": 11, "fontFamily": "Times New Roman"},
        "compat": {
            "compatibilityMode": flag("compatibilityMode", json!(12)),
            "noLeading": flag("noLeading", json!(false)),
            "doNotExpandShiftReturn": flag("doNotExpandShiftReturn", json!(false))
        },
        "authoritativeShaping": true
    });
    integral_numbers(&mut measurement);
    measurement
}

/// The request with every number as the parse model holds it.
fn raw_request(package: &Value, page_gap: f64) -> Value {
    let body = package.get("document").filter(|value| !value.is_null());
    let source_sections = body
        .and_then(|body| body.get("sections"))
        .and_then(Value::as_array);
    let final_properties = source_sections
        .and_then(|sections| sections.last())
        .and_then(|section| section.get("properties"))
        .filter(|value| !value.is_null())
        .or_else(|| body.and_then(|body| body.get("finalSectionProperties")));
    let mut sections = Vec::new();
    for section in source_sections.into_iter().flatten() {
        let mut entry = Map::new();
        if let Some(id) = section
            .get("id")
            .filter(|value| !value.is_null())
            .or_else(|| section["properties"].get("sectionId"))
        {
            entry.insert("sectionId".into(), id.clone());
        }
        copy_field(&mut entry, section, "properties");
        sections.push(Value::Object(entry));
    }
    let mut last = Map::new();
    if let Some(id) = sections
        .last()
        .and_then(|section| section.get("sectionId"))
        .filter(|value| !value.is_null())
        .or_else(|| body.and_then(|body| body["finalSectionProperties"].get("sectionId")))
    {
        last.insert("sectionId".into(), id.clone());
    }
    last.insert(
        "properties".into(),
        final_properties
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    sections.push(Value::Object(last));
    let mut regions = Map::new();
    regions.insert("sections".into(), Value::Array(sections));
    copy_field(&mut regions, package, "settings");
    if let Some(watermark) = final_properties.and_then(|properties| properties.get("watermark")) {
        regions.insert("watermark".into(), watermark.clone());
    }
    let header_watermarks: Map<String, Value> = package["headerEntries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let part = entry.get(1)?;
            let mut watermark = part
                .get("watermark")
                .filter(|value| !value.is_null())?
                .clone();
            if let Some(shape_box) = part.get("watermarkBox").filter(|value| !value.is_null()) {
                watermark["box"] = shape_box.clone();
            }
            Some((entry.get(0)?.as_str()?.to_owned(), watermark))
        })
        .collect();
    if !header_watermarks.is_empty() {
        regions.insert("headerWatermarks".into(), Value::Object(header_watermarks));
    }
    let mut options = Map::new();
    copy_field(&mut options, package, "contractVersion");
    options.insert("pageGap".into(), json!(page_gap));
    let mut contents = Vec::new();
    for (field, kind) in [("footnotes", "footnote"), ("endnotes", "endnote")] {
        for note in package[field].as_array().into_iter().flatten() {
            if let Some(note_type) = note["noteType"].as_str()
                && !note_type.is_empty()
                && note_type != "normal"
            {
                continue;
            }
            let mut entry = Map::new();
            copy_field(&mut entry, note, "id");
            entry.insert("noteKind".into(), json!(kind));
            entry.insert("height".into(), json!(0));
            contents.push(Value::Object(entry));
        }
    }
    json!({
        "bodyStory": "body",
        "options": options,
        "regions": regions,
        "notes": {"contents": contents},
        "renderEnv": render_environment(package),
    })
}

/// Writes integral numbers as integers. The parse model stores every number as a float, while
/// layout reads ids, counts and starts (note ids, `numStart`, footnote columns) as integers and
/// accepts integers wherever it reads a float.
fn integral_numbers(value: &mut Value) {
    match value {
        Value::Number(number) if !number.is_i64() && !number.is_u64() => {
            if let Some(float) = number.as_f64()
                && float.fract() == 0.0
                && float.abs() <= 9_007_199_254_740_992.0
            {
                *value = json!(float as i64);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(integral_numbers),
        Value::Object(map) => map.values_mut().for_each(integral_numbers),
        _ => {}
    }
}

fn copy_field(target: &mut Map<String, Value>, source: &Value, name: &str) {
    if let Some(value) = source.get(name) {
        target.insert(name.into(), value.clone());
    }
}

fn render_environment(package: &Value) -> Value {
    let mut env = Map::new();
    if let Some(theme) = package.get("theme") {
        env.insert("fontTheme".into(), theme.clone());
    }
    copy_field(&mut env, &package["settings"], "compatibilityFlags");
    let theme_colors: Map<String, Value> = package["theme"]["colorScheme"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, value)| value.is_string())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    env.insert("themeColors".into(), Value::Object(theme_colors));
    env.insert(
        "defaultTabStopTwips".into(),
        package["settings"]["defaultTabStop"].clone(),
    );
    env.insert("numericIds".into(), json!({}));
    env.insert("showHiddenText".into(), json!(false));
    let mut toc_ids = Vec::new();
    if let Some(definitions) = package.get("styles").filter(|value| !value.is_null()) {
        let styles = definitions["styles"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let default = styles.iter().find(|style| {
            style["type"] == "paragraph"
                && style["default"].as_bool() == Some(true)
                && style["styleId"].as_str().is_some_and(|id| !id.is_empty())
        });
        let default = default.or_else(|| {
            styles
                .iter()
                .find(|style| style["type"] == "paragraph" && style["styleId"] == "Normal")
        });
        if let Some(style) = default {
            env.insert("defaultParagraphStyleId".into(), style["styleId"].clone());
        }
        let language: Map<String, Value> = definitions["docDefaults"]["rPr"]["language"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, value)| {
                matches!(key.as_str(), "latin" | "eastAsia" | "bidi")
                    && value.as_str().is_some_and(|tag| !tag.is_empty())
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if !language.is_empty() {
            env.insert("docDefaultLanguage".into(), Value::Object(language));
        }
        let doc_default = definitions["docDefaults"]["rPr"]["fontSize"]
            .as_f64()
            .unwrap_or(20.0);
        let by_id: HashMap<_, _> = styles
            .iter()
            .filter_map(|style| style["styleId"].as_str().map(|id| (id, style)))
            .collect();
        let mut sizes = Map::new();
        let mut hyperlink_sizes = Map::new();
        for style in styles {
            let Some(id) = style["styleId"].as_str().filter(|id| !id.is_empty()) else {
                continue;
            };
            let paragraph = style["type"] == "paragraph";
            let hyperlink = style["type"] == "character"
                && [Some(id), style["name"].as_str()]
                    .into_iter()
                    .flatten()
                    .any(|name| {
                        name.eq_ignore_ascii_case("Hyperlink")
                            || name.eq_ignore_ascii_case("FollowedHyperlink")
                    });
            if paragraph
                && [Some(id), style["name"].as_str()]
                    .into_iter()
                    .flatten()
                    .any(is_toc_name)
                && !toc_ids.contains(&json!(id))
            {
                toc_ids.push(json!(id));
            }
            if !paragraph && !hyperlink {
                continue;
            }
            let target = if hyperlink {
                &mut hyperlink_sizes
            } else {
                &mut sizes
            };
            if target.contains_key(id) {
                continue;
            }
            let mut current = Some(style);
            let mut seen = HashSet::new();
            let mut size = None;
            while let Some(style) = current {
                if !seen.insert(style["styleId"].as_str()) {
                    break;
                }
                if let Some(value) = style["rPr"]["fontSize"].as_f64() {
                    size = Some(value);
                    break;
                }
                current = style["basedOn"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .and_then(|id| by_id.get(id).copied());
            }
            if let Some(size) = size.or(if hyperlink { None } else { Some(doc_default) }) {
                target.insert(id.into(), json!(size / 2.0));
            }
        }
        if !sizes.is_empty() {
            env.insert("paragraphStyleFontSizes".into(), Value::Object(sizes));
        }
        if !hyperlink_sizes.is_empty() {
            env.insert(
                "hyperlinkStyleFontSizes".into(),
                Value::Object(hyperlink_sizes),
            );
        }
        env.insert("docDefaultFontSize".into(), json!(doc_default / 2.0));
        let tables = styles.iter().filter(|style| style["type"] == "table");
        let margins: Map<String, Value> = tables
            .clone()
            .filter_map(|style| {
                let id = style["styleId"].as_str().filter(|id| !id.is_empty())?;
                let margins = &style["tblPr"]["cellMargins"];
                margins
                    .is_object()
                    .then(|| (id.to_owned(), margins.clone()))
            })
            .collect();
        if !margins.is_empty() {
            env.insert("tableStyleCellMargins".into(), Value::Object(margins));
        }
        if let Some(id) = tables
            .filter(|style| style["default"].as_bool() == Some(true))
            .find_map(|style| style["styleId"].as_str().filter(|id| !id.is_empty()))
        {
            env.insert("defaultTableStyleId".into(), json!(id));
        }
    }
    env.insert("tocStyleIds".into(), Value::Array(toc_ids));
    Value::Object(env)
}

fn is_toc_name(name: &str) -> bool {
    let Some(prefix) = name.get(..3) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("TOC") {
        return false;
    }
    let suffix = name[3..].trim_start_matches(|ch: char| {
        matches!(ch, '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}'
            | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}'
            | '\u{205f}' | '\u{3000}' | '\u{feff}')
    });
    !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
}

