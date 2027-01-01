// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::docx_edit::{EditCtx, EditingDoc, map_string};
use serde_json::{Map as JsonMap, Value};
use exav_render_ooxml::shim::yrs::{Map, MapPrelim, ReadTxn, Text, Transact};

pub(crate) const DOCUMENT_PROPERTIES: &str = "documentProperties";

impl EditingDoc {
    pub fn document_properties_json(&self) -> String {
        let txn = self.yrs_doc().transact();
        let mut values = JsonMap::new();
        if let Some(properties) = txn.get_map(DOCUMENT_PROPERTIES) {
            for key in properties.keys(&txn) {
                if let Some(value) = map_string(&properties, &txn, key)
                    .and_then(|json| serde_json::from_str::<Value>(&json).ok())
                {
                    values.insert(key.to_owned(), value);
                }
            }
        }
        Value::Object(values).to_string()
    }

}

