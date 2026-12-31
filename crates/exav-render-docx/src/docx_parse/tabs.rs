// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Tab-stop leaf parsing plus bounded pure resolution helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::docx_parse::xml::XmlElement;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabStop {
    pub position: f64,
    pub alignment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leader: Option<String>,
}

