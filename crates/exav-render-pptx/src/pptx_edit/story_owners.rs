// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use exav_render_ooxml::shim::yrs::{Any, Array, ArrayRef, Map, MapRef, Out, ReadTxn};

use crate::pptx_edit::deck::{
    live_shape_order, live_slide_ids, map_string_array, shape_ref, slide_ref, slide_shape_order,
};
use crate::pptx_edit::{EditResult, SLIDE_ORDER};

/// Slide id and shape ids from a top-level shape down to the shape that owns a story.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OwnerPath {
    slide_id: String,
    shape_ids: Vec<String>,
}

impl OwnerPath {
    pub(crate) fn owner(&self) -> Option<(String, String)> {
        let shape_id = self.shape_ids.last()?;
        Some((self.slide_id.clone(), shape_id.clone()))
    }
}

/// Per-session memo of story owners; each answer is re-checked against the current document.
#[derive(Default)]
pub(crate) struct StoryOwners {
    paths: RefCell<HashMap<String, OwnerPath>>,
    #[cfg(any())]
    pub(crate) counts: std::cell::Cell<LookupCounts>,
}

impl StoryOwners {
    pub(crate) fn owner<T: ReadTxn>(
        &self,
        txn: &T,
        story_id: &str,
    ) -> EditResult<Option<(String, String)>> {
        let cached = self
            .paths
            .borrow()
            .get(story_id)
            .map(|path| path.owner().filter(|_| path_holds(txn, story_id, path)));
        if let Some(Some(owner)) = cached {
            #[cfg(any())]
            self.note(|counts| counts.hits += 1);
            return Ok(Some(owner));
        }
        #[cfg(any())]
        if cached.is_some() {
            self.note(|counts| counts.rejected += 1);
        }
        let Some(path) = find_path(txn, story_id) else {
            #[cfg(any())]
            self.note(|counts| counts.none += 1);
            self.paths.borrow_mut().remove(story_id);
            return Ok(None);
        };
        let owner = path.owner();
        self.paths.borrow_mut().insert(story_id.to_owned(), path);
        Ok(owner)
    }

}

fn path_holds<T: ReadTxn>(txn: &T, story_id: &str, path: &OwnerPath) -> bool {
    let Some(top) = path.shape_ids.first() else {
        return false;
    };
    let Ok(slide) = slide_ref(txn, &path.slide_id) else {
        return false;
    };
    let slide_listed = txn
        .get_array(SLIDE_ORDER)
        .is_some_and(|order| order_lists(&order, txn, &path.slide_id));
    if !slide_listed
        || !slide_shape_order(&slide, txn).is_ok_and(|order| order_lists(&order, txn, top))
    {
        return false;
    }
    let mut parent: Option<MapRef> = None;
    for shape_id in &path.shape_ids {
        if let Some(parent) = &parent
            && !array_lists(parent, txn, "children", shape_id)
        {
            return false;
        }
        let Ok(shape) = shape_ref(txn, shape_id) else {
            return false;
        };
        parent = Some(shape);
    }
    parent.is_some_and(|owner| array_lists(&owner, txn, "textStories", story_id))
}

fn order_lists<T: ReadTxn>(order: &ArrayRef, txn: &T, id: &str) -> bool {
    order
        .iter(txn)
        .any(|value| matches!(value, Out::Any(Any::String(entry)) if &*entry == id))
}

fn array_lists<T: ReadTxn>(map: &MapRef, txn: &T, key: &str, id: &str) -> bool {
    match map.get(txn, key) {
        Some(Out::Any(Any::Array(values))) => values
            .iter()
            .any(|value| matches!(value, Any::String(entry) if &**entry == id)),
        _ => false,
    }
}

/// First path to a live owner of `story_id`, skipping anything that cannot be read.
pub(crate) fn find_path<T: ReadTxn>(txn: &T, story_id: &str) -> Option<OwnerPath> {
    for slide_id in live_slide_ids(txn).ok()? {
        let Some(top) = slide_ref(txn, &slide_id)
            .and_then(|slide| slide_shape_order(&slide, txn))
            .and_then(|order| live_shape_order(&order, txn))
            .ok()
        else {
            continue;
        };
        let mut pending: Vec<Vec<String>> = top.into_iter().rev().map(|id| vec![id]).collect();
        let mut seen = HashSet::new();
        while let Some(path) = pending.pop() {
            let Some(id) = path.last() else {
                continue;
            };
            if !seen.insert(id.clone()) {
                continue;
            }
            let Ok(shape) = shape_ref(txn, id) else {
                continue;
            };
            if array_lists(&shape, txn, "textStories", story_id) {
                let found = OwnerPath {
                    slide_id: slide_id.clone(),
                    shape_ids: path,
                };
                if path_holds(txn, story_id, &found) {
                    return Some(found);
                }
                continue;
            }
            let Ok(children) = map_string_array(&shape, txn, "children") else {
                continue;
            };
            for child in children.into_iter().rev() {
                let mut next = path.clone();
                next.push(child);
                pending.push(next);
            }
        }
    }
    None
}

