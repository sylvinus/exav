// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::docx_parse::HeaderFooterAliasGroup;
use exav_render_ooxml::shim::yrs::{Any, Map, Out, ReadTxn, Transact};

use crate::docx_edit::{EditCtx, EditingDoc, map_string};

const HF_ALIASES: &str = "hfAliases";

pub(crate) fn story_id(relationship_id: &str) -> String {
    format!("hf:{relationship_id}")
}

#[cfg(any())]
thread_local! {
    pub(crate) static ALIAS_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn parse_groups(json: &str) -> Result<Vec<HeaderFooterAliasGroup>, String> {
    #[cfg(any())]
    ALIAS_PARSES.set(ALIAS_PARSES.get() + 1);
    let groups: Vec<HeaderFooterAliasGroup> =
        serde_json::from_str(json).map_err(|error| error.to_string())?;
    let mut ids = HashSet::new();
    for group in &groups {
        if group.relationship_ids.len() < 2 {
            return Err(
                "a header/footer alias group needs at least two relationship ids".to_owned(),
            );
        }
        for id in &group.relationship_ids {
            if id.is_empty() || !ids.insert(id) {
                return Err(
                    "header/footer relationship ids must be non-empty and unique".to_owned(),
                );
            }
        }
    }
    Ok(groups)
}

#[derive(Default)]
pub(crate) struct ProjectionAliases {
    declaration: Option<Arc<str>>,
    groups: Vec<ProjectionAliasGroup>,
    by_root: HashMap<String, usize>,
}

struct ProjectionAliasGroup {
    roots: Arc<[String]>,
    activity: Option<(u64, bool)>,
}

impl ProjectionAliasGroup {
}

impl ProjectionAliases {
}

impl EditingDoc {
    /// The content story for a header/footer relationship in the current state.
    #[doc(hidden)]
    pub fn header_footer_story(&self, relationship_id: &str) -> String {
        self.header_footer_aliases()
            .into_iter()
            .find_map(|(alias, canonical)| (alias == relationship_id).then(|| story_id(&canonical)))
            .unwrap_or_else(|| story_id(relationship_id))
    }

    /// Active header/footer aliases paired with their canonical relationship ids.
    #[doc(hidden)]
    pub fn header_footer_aliases(&self) -> Vec<(String, String)> {
        let txn = self.yrs_doc().transact();
        self.header_footer_aliases_in(&txn)
    }

    pub(crate) fn header_footer_aliases_in<T: ReadTxn>(&self, txn: &T) -> Vec<(String, String)> {
        let Some(groups) = txn
            .get_map(crate::docx_edit::identity::SESSION)
            .and_then(|session| map_string(&session, txn, HF_ALIASES))
            .and_then(|json| parse_groups(&json).ok())
        else {
            return Vec::new();
        };
        let stories = txn.get_map(crate::docx_edit::STORIES);
        let mut aliases = Vec::new();
        for group in groups {
            let canonical = &group.relationship_ids[0];
            let inactive = group.relationship_ids[1..].iter().any(|alias| {
                let root = story_id(alias);
                let prefix = format!("{root}:");
                stories.as_ref().is_some_and(|stories| {
                    crate::docx_edit::live_stories(stories, txn)
                        .any(|(key, _)| key == root || key.starts_with(&prefix))
                })
            });
            if !inactive {
                aliases.extend(
                    group.relationship_ids[1..]
                        .iter()
                        .map(|alias| (alias.clone(), canonical.clone())),
                );
            }
        }
        aliases
    }
}

