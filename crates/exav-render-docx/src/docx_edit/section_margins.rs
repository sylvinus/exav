// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::docx_edit::{EditCtx, EditingDoc, map_string};
use serde_json::{Map as JsonMap, Value};
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Map, Out, ReadTxn, Text, Transact};

pub(crate) const SECTION_MARGINS: &str = "sectionMargins";

impl EditingDoc {
    pub fn section_margins_json(&self) -> String {
        let txn = self.yrs_doc().transact();
        let margins = txn
            .get_map(SECTION_MARGINS)
            .expect("section margins root is declared");
        let mut values = JsonMap::new();
        for key in margins.keys(&txn) {
            if let Some(value) = map_string(&margins, &txn, key)
                .and_then(|json| serde_json::from_str::<Value>(&json).ok())
            {
                values.insert(key.to_owned(), value);
            }
        }
        Value::Object(values).to_string()
    }

    pub(crate) fn final_section_properties(&self) -> Option<Value> {
        let parts: Value = serde_json::from_str(&self.part_metadata_json()).ok()?;
        let properties: Value = serde_json::from_str(&self.document_properties_json()).ok()?;
        let base = parts
            .pointer("/body/finalSectionProperties")
            .filter(|value| value.is_object())
            .cloned()
            .or_else(|| {
                properties
                    .pointer("/metadata/body/finalSectionProperties")
                    .filter(|value| value.is_object())
                    .cloned()
            })
            .or_else(|| {
                self.source_metadata()
                    .and_then(|source| source.read().final_section.clone())
            });
        let overrides: Value = serde_json::from_str(&self.section_margins_json()).ok()?;
        let patch = overrides.get("final").and_then(Value::as_object);
        if patch.is_none() {
            return base;
        }
        let mut result = base
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default();
        result.extend(patch?.clone());
        Some(Value::Object(result))
    }

}

