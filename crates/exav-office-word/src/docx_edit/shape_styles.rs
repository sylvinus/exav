// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::sync::Arc;

use serde_json::Value;
use exav_office_base::shim::sha2::{Digest, Sha256};
use exav_office_base::shim::yrs::{Any, Doc, Map, Out, ReadTxn, Transact};

use crate::docx_edit::{EditingDoc, StyleResolver};

pub(crate) const SHAPE_STYLES: &str = "shapeStyles";
const RESOLVER: &str = "resolver";
const MAX_RESOLVER_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct ResolverCache {
    json: Option<Arc<str>>,
    resolver: Option<Arc<StyleResolver>>,
}

impl EditingDoc {
    pub(crate) fn shape_style_resolver(&self) -> Option<Arc<StyleResolver>> {
        let txn = self.yrs_doc().transact();
        let json = txn
            .get_map(SHAPE_STYLES)
            .and_then(|root| root.get(&txn, RESOLVER))
            .and_then(|value| match value {
                Out::Any(Any::String(json)) => Some(json),
                _ => None,
            });
        let mut cache = self.shape_styles.lock().unwrap();
        let unchanged = match (&cache.json, &json) {
            (Some(previous), Some(current)) => {
                Arc::ptr_eq(previous, current) || previous == current
            }
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            cache.resolver = json
                .as_deref()
                .filter(|json| json.len() <= MAX_RESOLVER_BYTES)
                .and_then(|json| serde_json::from_str(json).ok())
                .map(Arc::new);
        }
        cache.json = json;
        cache.resolver.clone()
    }
}

fn has_text_box_content(value: &Value, legacy: bool) -> bool {
    match value {
        Value::Array(values) => values
            .iter()
            .any(|value| has_text_box_content(value, false)),
        Value::Object(values) => {
            let content = (value.get("type").and_then(Value::as_str) == Some("shape"))
                .then(|| value.pointer("/textBody/content"))
                .flatten()
                .or_else(|| {
                    (legacy || value.get("type").and_then(Value::as_str) == Some("textBox"))
                        .then(|| value.get("content"))
                        .flatten()
                });
            content.is_some_and(|content| {
                content
                    .as_array()
                    .is_some_and(|content| !content.is_empty())
            }) || values
                .iter()
                .any(|(key, child)| has_text_box_content(child, key == "textBox"))
        }
        _ => false,
    }
}

pub(crate) fn for_package(package: &Value, styles: &StyleResolver) -> Option<StyleResolver> {
    has_text_box_content(package, false).then(|| styles.for_shape_styles())
}

pub(crate) fn seed(document: &EditingDoc, styles: &StyleResolver) {
    let json = serde_json::to_string(styles).expect("shape style resolver JSON");
    if json.len() > MAX_RESOLVER_BYTES {
        return;
    }
    let digest = Sha256::digest(json.as_bytes());
    let client = u64::from_le_bytes(digest[..8].try_into().unwrap()) & ((1 << 53) - 1);
    let seed = Doc::with_client_id(client);
    let root = seed.get_or_insert_map(SHAPE_STYLES);
    let mut txn = seed.transact_mut();
    root.insert(&mut txn, RESOLVER, json.as_str());
    let update = txn.encode_update_v1();
    drop(txn);
    document
        .apply_verbatim_v1(&update)
        .expect("shape style seed applies");
}

