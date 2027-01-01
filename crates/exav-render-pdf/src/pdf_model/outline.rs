//! The outline (ISO 32000-2 12.3.3).

use std::collections::HashSet;

use super::{Action, Bounds, Model, Raw, Read};

/// An entry of the outline. The list is in reading order: the children of an
/// entry follow it, one `level` down.
#[derive(Clone, Debug, PartialEq)]
pub struct OutlineItem {
    /// 0 for the entries at the top.
    pub level: usize,
    pub title: String,
    pub action: Option<Action>,
    /// Whether its children are shown.
    pub open: bool,
    pub bold: bool,
    pub italic: bool,
    /// Red, green and blue, 0 to 1.
    pub color: Option<[f64; 3]>,
}

impl Model<'_> {
    pub fn outline(&self, bounds: &Bounds) -> Read<Vec<OutlineItem>> {
        let mut walk = self.walk(bounds);
        let mut out = Vec::new();
        let base = self.uri_base(&mut walk);
        let mut seen = HashSet::new();
        let mut stack: Vec<(Raw<'_>, usize)> = walk
            .dict(&self.catalog(), b"Outlines")
            .and_then(|o| o.get_raw(b"First"))
            .map(|first| (first, 0))
            .into_iter()
            .collect();
        while let Some((value, level)) = stack.pop() {
            if !walk.first_visit(&value, &mut seen) {
                continue;
            }
            if !walk.item() {
                break;
            }
            let Some(item) = walk.resolve(value).and_then(|o| o.into_dict()) else {
                continue;
            };
            let flags = walk.integer(&item, b"F").unwrap_or(0);
            let color = walk.numbers(&item, b"C").try_into().ok();
            let action = match walk.get(&item, b"Dest") {
                Some(d) => Some(Action::GoTo(self.destination_of(&mut walk, d, false))),
                None => walk
                    .dict(&item, b"A")
                    .and_then(|a| self.action(&mut walk, &a, &base)),
            };
            out.push(OutlineItem {
                level,
                title: walk.text(&item, b"Title").unwrap_or_default(),
                action,
                open: walk.integer(&item, b"Count").is_some_and(|n| n > 0),
                bold: flags & 2 != 0,
                italic: flags & 1 != 0,
                color,
            });
            // The child is popped first.
            if let Some(next) = item.get_raw(b"Next") {
                stack.push((next, level));
            }
            if let Some(child) = item.get_raw(b"First")
                && walk.depth(level + 1)
            {
                stack.push((child, level + 1));
            }
        }
        walk.done(out)
    }
}
