//! Name trees and number trees (ISO 32000-2 7.9.6 and 7.9.7).

use std::collections::HashSet;

use super::{ObjectIdentifier, Raw, Walk};
use crate::hayro::syntax::object::{Dict, MaybeRef, Object};

impl<'p> Walk<'p> {
    /// The value of `key` in the name tree under `root`. A node whose
    /// `/Limits` leave the key out is not read.
    pub(super) fn name_lookup(&mut self, root: Dict<'p>, key: &[u8]) -> Option<Raw<'p>> {
        let mut found = None;
        self.tree(root, Some(key), b"Names", |walk, k, v| {
            if walk.resolve(k).and_then(Object::into_string).as_deref() == Some(key) {
                found = Some(v);
                return false;
            }
            true
        });
        found
    }

    /// Whether the name tree under `root` has an entry.
    pub(super) fn name_tree_has_entry(&mut self, root: Dict<'p>) -> bool {
        let mut has = false;
        self.tree(root, None, b"Names", |_, _, _| {
            has = true;
            false
        });
        has
    }

    /// Every entry of the number tree under `root`, as written.
    pub(super) fn number_entries(&mut self, root: Dict<'p>) -> Vec<(i64, Raw<'p>)> {
        let mut out = Vec::new();
        self.tree(root, None, b"Nums", |walk, k, v| {
            if let Some(n) = walk.resolve(k).and_then(Object::into_number) {
                out.push((n.as_i64(), v));
            }
            true
        });
        out
    }

    /// Hands each key and value pair of the leaves to `entry` until it says
    /// `false`.
    pub(super) fn tree(
        &mut self,
        root: Dict<'p>,
        key: Option<&[u8]>,
        leaves: &[u8],
        mut entry: impl FnMut(&mut Self, Raw<'p>, Raw<'p>) -> bool,
    ) {
        let mut seen = HashSet::<ObjectIdentifier>::new();
        seen.extend(root.obj_id());
        let mut stack = vec![(root, 0)];
        while let Some((node, depth)) = stack.pop() {
            let pairs = self.array(&node, leaves);
            let mut pairs = pairs.iter().flat_map(|a| a.raw_iter());
            while let (Some(k), Some(v)) = (pairs.next(), pairs.next()) {
                if !self.item() || !entry(self, k, v) {
                    return;
                }
            }
            let kids = self.array(&node, b"Kids");
            let mut below = Vec::new();
            for kid in self.members(kids) {
                if !self.first_visit(&kid, &mut seen) || !self.depth(depth + 1) {
                    continue;
                }
                let dict = match kid {
                    MaybeRef::Ref(_) => self.resolve(kid).and_then(Object::into_dict),
                    MaybeRef::NotRef(o) => o.into_dict(),
                };
                let Some(dict) = dict else { continue };
                if key.is_some_and(|key| self.outside_limits(&dict, key)) {
                    continue;
                }
                below.push((dict, depth + 1));
            }
            // In the order written.
            stack.extend(below.into_iter().rev());
        }
    }

    fn outside_limits(&mut self, node: &Dict<'p>, key: &[u8]) -> bool {
        let limits = self.array(node, b"Limits");
        let mut limits = self
            .members(limits)
            .into_iter()
            .map(|v| self.resolve(v).and_then(Object::into_string));
        match (limits.next().flatten(), limits.next().flatten()) {
            (Some(low), Some(high)) => key < &low[..] || key > &high[..],
            _ => false,
        }
    }
}
