//! Layers: the optional content of a document (ISO 32000-2 8.11).

use std::collections::{HashMap, HashSet};

use super::oc::{Event, hidden_by_default};
use super::{Bounds, Model, ObjectIdentifier, Raw, Read};
use crate::hayro::syntax::object::{MaybeRef, Object};

/// An optional content group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub id: ObjectIdentifier,
    pub name: String,
    /// The person may not switch it.
    pub locked: bool,
    /// Whether it shows when the document is viewed, by default.
    pub view: bool,
    /// Whether it prints, by default.
    pub print: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderItem {
    /// An index into [`Layers::groups`].
    Group(usize),
    /// A heading with no group of its own.
    Label(String),
}

/// A line of the list shown to a person. What is below an entry follows it,
/// one `level` down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderEntry {
    pub level: usize,
    pub item: OrderItem,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layers {
    pub groups: Vec<Layer>,
    /// The default configuration's `/Order`. A group not in it is not listed.
    pub order: Vec<OrderEntry>,
    /// Sets of which at most one group is on: indices into `groups`.
    pub radio_groups: Vec<Vec<usize>>,
    /// The name of the default configuration.
    pub name: Option<String>,
}

impl Layers {
    /// The groups hidden by default when viewing (`print`: when printing), for
    /// [`super::Membership::visible`].
    pub fn hidden(&self, print: bool) -> HashSet<ObjectIdentifier> {
        self.groups
            .iter()
            .filter(|g| if print { !g.print } else { !g.view })
            .map(|g| g.id)
            .collect()
    }
}

impl Model<'_> {
    pub fn layers(&self, bounds: &Bounds) -> Read<Layers> {
        let mut walk = self.walk(bounds);
        let mut out = Layers::default();
        let Some(properties) = walk.dict(&self.catalog(), b"OCProperties") else {
            return walk.done(out);
        };
        let config = walk.dict(&properties, b"D").unwrap_or_default();
        out.name = walk.text(&config, b"Name");

        let mut index = HashMap::new();
        let groups = walk.array(&properties, b"OCGs");
        for member in walk.members(groups) {
            let Some(r) = member.as_obj_ref() else {
                continue;
            };
            let id = ObjectIdentifier::from(r);
            let Some(dict) = walk.resolve(member).and_then(|o| o.into_dict()) else {
                continue;
            };
            if index.insert(id, out.groups.len()).is_some() {
                continue;
            }
            out.groups.push(Layer {
                id,
                name: walk.text(&dict, b"Name").unwrap_or_default(),
                locked: false,
                view: true,
                print: true,
            });
        }

        let view = walk.counted(|reading| hidden_by_default(&properties, Event::View, reading));
        let print = walk.counted(|reading| hidden_by_default(&properties, Event::Print, reading));
        for group in &mut out.groups {
            group.view = !view.contains(&group.id);
            group.print = !print.contains(&group.id);
        }

        let group_of = |v: &Raw<'_>| index.get(&v.as_obj_ref()?.into()).copied();
        let locked = walk.array(&config, b"Locked");
        for member in walk.members(locked) {
            if let Some(i) = group_of(&member) {
                out.groups[i].locked = true;
            }
        }
        let radio = walk.array(&config, b"RBGroups");
        for set in walk.members(radio) {
            let set = walk.resolve(set).and_then(Object::into_array);
            let set: Vec<usize> = walk.members(set).iter().filter_map(group_of).collect();
            if !set.is_empty() {
                out.radio_groups.push(set);
            }
        }

        // Each nested array is read once: an array can name itself.
        let mut seen = HashSet::new();
        let order = walk.array(&config, b"Order");
        let mut stack: Vec<(Raw<'_>, usize)> = walk
            .members(order)
            .into_iter()
            .rev()
            .map(|v| (v, 0))
            .collect();
        while let Some((value, level)) = stack.pop() {
            if let Some(i) = group_of(&value) {
                out.order.push(OrderEntry {
                    level,
                    item: OrderItem::Group(i),
                });
                continue;
            }
            if matches!(value, MaybeRef::Ref(_)) && !walk.first_visit(&value, &mut seen) {
                continue;
            }
            let Some(array) = walk.resolve(value).and_then(Object::into_array) else {
                continue;
            };
            let mut members = walk.members(Some(array)).into_iter().peekable();
            let label = members.peek().and_then(|first| match first {
                MaybeRef::NotRef(Object::String(s)) => Some(super::text::decode(s)),
                _ => None,
            });
            // What a nested array holds is below the entry before it, or below
            // the string it starts with, which is a heading.
            if let Some(label) = label {
                members.next();
                walk.charge(label.len());
                out.order.push(OrderEntry {
                    level,
                    item: OrderItem::Label(label),
                });
            }
            let below = level + 1;
            if !walk.depth(below) {
                continue;
            }
            let members: Vec<_> = members.collect();
            stack.extend(members.into_iter().rev().map(|v| (v, below)));
        }
        walk.done(out)
    }
}
