//! Positions that stay with the content around them, following yrs 0.27.4
//! `sticky_index.rs`, its binary form included.

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::sync::Arc;

use super::ids::{ClientID, ID};
use super::shared::{ArrayRef, Branch, BranchPtr, TextRef};
use super::store::Content;
use super::txn::ReadTxn;
use super::update::{Decode, Encode, ReadError, Reader, write_string, write_var};

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IndexScope {
    Relative(ID),
    Nested(ID),
    Root(Arc<str>),
}

impl IndexScope {
    fn of(branch: &Branch) -> IndexScope {
        match branch.id() {
            super::shared::BranchID::Root(name) => IndexScope::Root(name),
            super::shared::BranchID::Nested(id) => IndexScope::Nested(id),
        }
    }
}

/// The side of the item a position sticks to.
#[repr(i8)]
#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Default)]
pub enum Assoc {
    #[default]
    After = 0,
    Before = -1,
}

impl Serialize for Assoc {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i8(*self as i8)
    }
}

impl<'de> Deserialize<'de> for Assoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(if i64::deserialize(deserializer)? < 0 {
            Assoc::Before
        } else {
            Assoc::After
        })
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct Offset {
    pub branch: BranchPtr,
    pub index: u32,
    pub assoc: Assoc,
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StickyIndex {
    scope: IndexScope,
    pub assoc: Assoc,
}

impl StickyIndex {
    pub fn new(scope: IndexScope, assoc: Assoc) -> Self {
        StickyIndex { scope, assoc }
    }

    pub fn from_id(id: ID, assoc: Assoc) -> Self {
        Self::new(IndexScope::Relative(id), assoc)
    }

    pub fn from_type<T, B>(_txn: &T, branch: &B, assoc: Assoc) -> Self
    where
        T: ReadTxn,
        B: AsRef<Branch>,
    {
        Self::new(IndexScope::of(branch.as_ref()), assoc)
    }

    pub fn scope(&self) -> &IndexScope {
        &self.scope
    }

    pub fn id(&self) -> Option<&ID> {
        match &self.scope {
            IndexScope::Relative(id) => Some(id),
            _ => None,
        }
    }

    /// The position `index` units into `branch`; `None` past the end.
    pub fn at<T: ReadTxn>(
        txn: &T,
        branch: BranchPtr,
        mut index: u32,
        assoc: Assoc,
    ) -> Option<Self> {
        if assoc == Assoc::Before {
            if index == 0 {
                return Some(Self::new(IndexScope::of(&branch), assoc));
            }
            index -= 1;
        }
        let store = txn.store();
        let data = &store.branches[branch.idx as usize];
        if data.head.is_none() {
            return (index == 0 && assoc == Assoc::Before)
                .then(|| Self::new(IndexScope::of(&branch), assoc));
        }
        if index > data.content_len {
            return None;
        }
        if let Some((idx, rest)) = store.unit_at(branch.idx, index) {
            // As yrs does, the offset is added in the document's units.
            let id = store.items[idx as usize].id;
            return Some(Self::from_id(ID::new(id.client, id.clock + rest), assoc));
        }
        // The end of the sequence.
        match (assoc, data.tail) {
            (Assoc::Before, Some(tail)) => {
                let item = &store.items[tail as usize];
                let last = ID::new(item.id.client, item.id.clock + item.len - 1);
                Some(Self::from_id(last, assoc))
            }
            _ => None,
        }
    }

    pub fn get_offset<T: ReadTxn>(&self, txn: &T) -> Option<Offset> {
        let store = txn.store();
        let (branch, index) = match &self.scope {
            IndexScope::Relative(id) => {
                let idx = store.item_index(id)?;
                let item = &store.items[idx as usize];
                if item.collected {
                    return None;
                }
                let index = if store.branch_deleted(item.parent) {
                    0
                } else {
                    let own = if item.deleted || !item.content.is_countable() {
                        0
                    } else if self.assoc == Assoc::After {
                        id.clock - item.id.clock
                    } else {
                        id.clock - item.id.clock + 1
                    };
                    own + store.units_before(idx)
                };
                (item.parent, index)
            }
            IndexScope::Nested(id) => {
                let item = &store.items[store.item_index(id)? as usize];
                let Content::Type(branch) = item.content else {
                    return None;
                };
                if item.collected {
                    return None;
                }
                (
                    branch,
                    self.end_of(store.branches[branch as usize].content_len),
                )
            }
            IndexScope::Root(name) => {
                let branch = *store.roots.get(name)?;
                (
                    branch,
                    self.end_of(store.branches[branch as usize].content_len),
                )
            }
        };
        Some(Offset {
            branch: BranchPtr::from(&store.branches[branch as usize].handle),
            index,
            assoc: self.assoc,
        })
    }

    fn end_of(&self, len: u32) -> u32 {
        match self.assoc {
            Assoc::After => len,
            Assoc::Before => 0,
        }
    }
}

pub trait IndexedSequence: AsRef<Branch> {
    fn sticky_index<T: ReadTxn>(&self, txn: &T, index: u32, assoc: Assoc) -> Option<StickyIndex> {
        StickyIndex::at(txn, BranchPtr::from(self.as_ref()), index, assoc)
    }
}

impl IndexedSequence for TextRef {}
impl IndexedSequence for ArrayRef {}

impl Encode for StickyIndex {
    fn encode_v1(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.scope {
            IndexScope::Relative(id) | IndexScope::Nested(id) => {
                let tag = if matches!(self.scope, IndexScope::Relative(_)) {
                    0
                } else {
                    2
                };
                write_var(&mut out, tag);
                write_var(&mut out, id.client.get());
                write_var(&mut out, id.clock.into());
            }
            IndexScope::Root(name) => {
                write_var(&mut out, 1);
                write_string(&mut out, name);
            }
        }
        // A signed number: 0, or -1.
        out.push(match self.assoc {
            Assoc::After => 0,
            Assoc::Before => 0x41,
        });
        out
    }
}

impl Decode for StickyIndex {
    fn decode_v1(data: &[u8]) -> Result<Self, ReadError> {
        let mut reader = Reader(data);
        let tag = reader.var()?;
        let scope = match tag {
            0 | 2 => {
                let client = ClientID::new(reader.var()?);
                let clock = u32::try_from(reader.var()?).map_err(|_| ReadError)?;
                let id = ID::new(client, clock);
                if tag == 0 {
                    IndexScope::Relative(id)
                } else {
                    IndexScope::Nested(id)
                }
            }
            1 => IndexScope::Root(reader.string()?.into()),
            _ => return Err(ReadError),
        };
        // The sign of a signed number is bit 6 of its first byte.
        let assoc = if reader.byte()? & 0x40 != 0 {
            Assoc::Before
        } else {
            Assoc::After
        };
        Ok(StickyIndex::new(scope, assoc))
    }
}

impl Serialize for StickyIndex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("StickyIndex", 2)?;
        match &self.scope {
            IndexScope::Relative(id) => s.serialize_field("item", id)?,
            IndexScope::Nested(id) => s.serialize_field("type", id)?,
            IndexScope::Root(name) => s.serialize_field("tname", &**name)?,
        }
        s.serialize_field("assoc", &self.assoc)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for StickyIndex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StickyIndexVisitor;

        impl<'de> Visitor<'de> for StickyIndexVisitor {
            type Value = StickyIndex;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("StickyIndex")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StickyIndex, A::Error> {
                let mut item = None;
                let mut ttype = None;
                let mut tname: Option<Arc<str>> = None;
                let mut assoc = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "item" => item = map.next_value()?,
                        "type" => ttype = map.next_value()?,
                        "tname" => tname = map.next_value::<Option<String>>()?.map(Into::into),
                        "assoc" => assoc = map.next_value()?,
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["item", "type", "tname", "assoc"],
                            ));
                        }
                    }
                }
                let scope = if let Some(id) = item {
                    IndexScope::Relative(id)
                } else if let Some(name) = tname {
                    IndexScope::Root(name)
                } else if let Some(id) = ttype {
                    IndexScope::Nested(id)
                } else {
                    return Err(serde::de::Error::missing_field("item"));
                };
                Ok(StickyIndex::new(scope, assoc.unwrap_or_default()))
            }
        }

        deserializer.deserialize_map(StickyIndexVisitor)
    }
}
