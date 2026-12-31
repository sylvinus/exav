// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::docx_edit::{EditCtx, EditingDoc, map_string};
use serde_json::Value;
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Out};
use exav_render_ooxml::shim::yrs::{Map, MapPrelim, ReadTxn, Text, Transact};
pub(crate) const PART_METADATA: &str = "partMetadata";

impl EditingDoc {
    pub fn part_metadata_json(&self) -> String {
        let txn = self.yrs_doc().transact();
        txn.get_map(PART_METADATA)
            .and_then(|root| map_string(&root, &txn, "metadata"))
            .unwrap_or_else(|| "{}".to_owned())
    }

}

