// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The fonts a document's layout asks for.

use crate::docx_parse::notes::Note;
use crate::docx_parse::s9::S9SectionWire;
use serde_json::{Value, json};

use exav_render_ooxml::fonts::FontNeed;

use crate::docx::{Document, DocumentModel, Error, ParseLimits, Result};

pub(crate) fn json_error(error: serde_json::Error) -> Error {
    Error::Render(error.to_string())
}

pub(crate) fn render_error(message: String) -> Error {
    if let Some(part) = crate::docx_parse::nesting::nesting_depth_part(&message) {
        crate::docx_parse::ParseError::ResourceLimit {
            kind: "nestingDepth",
            part: part.to_owned(),
        }
        .into()
    } else {
        Error::Render(message)
    }
}

/// The package fields a region layout request reads, serialized as in the parsed package.
pub(crate) fn layout_package(model: &DocumentModel) -> Result<Value> {
    let notes = |notes: &[Note]| -> Vec<Value> {
        notes
            .iter()
            .map(|note| json!({"id": note.id, "noteType": note.note_type}))
            .collect()
    };
    let mut document = serde_json::Map::new();
    if let Some(sections) = &model.body.sections {
        let sections: Vec<S9SectionWire> = sections
            .iter()
            .map(|section| S9SectionWire {
                id: section.id.clone(),
                properties: section.properties.clone(),
                content_start: 0,
                content_end: 0,
            })
            .collect();
        let sections = serde_json::to_value(sections).map_err(json_error)?;
        document.insert("sections".to_owned(), sections);
    }
    if let Some(properties) = &model.body.final_section_properties {
        let properties = serde_json::to_value(properties).map_err(json_error)?;
        document.insert("finalSectionProperties".to_owned(), properties);
    }
    let theme = serde_json::to_value(&model.theme).map_err(json_error)?;
    let settings = serde_json::to_value(&model.settings).map_err(json_error)?;
    let mut package = json!({
        "document": document,
        "theme": theme,
        "settings": settings,
        "footnotes": notes(&model.footnotes),
        "endnotes": notes(&model.endnotes),
    });
    if let Some(styles) = &model.styles {
        package["styles"] = serde_json::to_value(styles).map_err(json_error)?;
    }
    Ok(package)
}

pub(crate) fn engine_requirements(
    engine: &crate::docx_edit::EngineSession,
    request: &Value,
) -> Result<Vec<crate::docx_layout::measure_blocks::FontRequirement>> {
    let requirements = engine
        .layout_font_requirements_json(&request.to_string())
        .map_err(Error::Render)?;
    let requirements: Vec<Value> =
        serde_json::from_str(&requirements).map_err(|error| Error::Render(error.to_string()))?;
    Ok(requirements
        .iter()
        .map(|value| crate::docx_layout::measure_blocks::FontRequirement {
            key: value["key"].as_str().unwrap_or_default().to_owned(),
            family: value["family"].as_str().unwrap_or("Times New Roman").to_owned(),
            bold: value["bold"].as_bool().unwrap_or(false),
            italic: value["italic"].as_bool().unwrap_or(false),
            scripts: value["scripts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|script| script.as_str().map(str::to_owned))
                .collect(),
            characters: Default::default(),
            runs: value["runs"]
                .as_u64()
                .map_or(0, |runs| runs.min(u64::from(u32::MAX)) as u32),
        })
        .collect())
}

impl Document {
}
