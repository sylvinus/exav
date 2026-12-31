// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use serde::Serialize;
use serde_json::{Value, json};
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Map, Out, ReadTxn, Text};

use crate::docx_edit::{EditCtx, EditingDoc, map_string, story_ref};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionInfo {
    pub closing_paragraph_id: String,
    pub first_paragraph: usize,
    pub last_paragraph: usize,
    pub authored: Value,
    pub resolved: Value,
}

fn properties(values: &std::collections::BTreeMap<String, Any>) -> Option<Value> {
    values
        .get("sectPr")
        .or_else(|| values.get("_sectionProperties"))
        .and_then(|value| serde_json::to_value(value).ok())
        .filter(Value::is_object)
        .or_else(|| {
            values
                .get("sectionBreakType")
                .and_then(|value| serde_json::to_value(value).ok())
                .filter(Value::is_string)
                .map(|kind| json!({"sectionStart":kind}))
        })
}

impl EditingDoc {
    pub fn list_sections(&self) -> Result<Vec<SectionInfo>, String> {
        let paragraphs = self.paragraphs("body").map_err(|error| error.to_string())?;
        let margins: Value = serde_json::from_str(&self.section_margins_json())
            .map_err(|error| error.to_string())?;
        let mut result = Vec::new();
        let mut first = 1;
        for (index, paragraph) in paragraphs.iter().enumerate() {
            if let Some(mut authored) = properties(&paragraph.properties) {
                if let Some(patch) = margins.get(&paragraph.para_id).and_then(Value::as_object) {
                    authored.as_object_mut().unwrap().extend(patch.clone());
                }
                result.push(SectionInfo {
                    closing_paragraph_id: paragraph.para_id.clone(),
                    first_paragraph: first,
                    last_paragraph: index + 1,
                    resolved: authored.clone(),
                    authored,
                });
                first = index + 2;
            }
        }
        let authored = self.final_section_properties().unwrap_or_else(|| json!({}));
        result.push(SectionInfo {
            closing_paragraph_id: "final".to_owned(),
            first_paragraph: first,
            last_paragraph: paragraphs.len(),
            resolved: authored.clone(),
            authored,
        });
        let mut resolved: Vec<crate::docx_parse::SectionProperties> = result
            .iter()
            .map(|section| {
                let mut value =
                    serde_json::to_value(crate::docx_parse::section::default_section_properties())
                        .map_err(|error| error.to_string())?;
                value
                    .as_object_mut()
                    .unwrap()
                    .extend(section.authored.as_object().unwrap().clone());
                serde_json::from_value(value).map_err(|error| error.to_string())
            })
            .collect::<Result<_, _>>()?;
        crate::docx_parse::section::apply_section_inheritance(&mut resolved);
        for (section, properties) in result.iter_mut().zip(resolved) {
            section.resolved =
                serde_json::to_value(properties).map_err(|error| error.to_string())?;
        }
        Ok(result)
    }

}

