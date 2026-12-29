//! The small binary forms, and the one kind of update supported: map entries
//! added to root maps, which is how the seeding code writes under another
//! client's id. The update bytes are this module's own, not the yrs format.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use super::Any;
use super::ids::{ClientID, ID, StateVector};
use super::shared::{BranchID, Kind};
use super::store::{Content, Item};
use super::txn::TransactionMut;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadError;

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed or unsupported data")
    }
}

impl std::error::Error for ReadError {}

pub type UpdateError = ReadError;

pub trait Encode {
    fn encode_v1(&self) -> Vec<u8>;
}

pub trait Decode: Sized {
    fn decode_v1(data: &[u8]) -> Result<Self, ReadError>;

    /// From yrs's own decoder, which only syncing uses.
    fn decode<D: super::absent::Decoder>(_: &mut D) -> Result<Self, ReadError> {
        super::absent::absent("decode")
    }
}

pub(crate) fn write_var(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub(crate) fn write_string(out: &mut Vec<u8>, value: &str) {
    write_var(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn byte(&mut self) -> Result<u8, ReadError> {
        let (&first, rest) = self.0.split_first().ok_or(ReadError)?;
        self.0 = rest;
        Ok(first)
    }

    pub fn var(&mut self) -> Result<u64, ReadError> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(ReadError)
    }

    pub fn string(&mut self) -> Result<&'a str, ReadError> {
        std::str::from_utf8(self.bytes()?).map_err(|_| ReadError)
    }

    /// A length and that many bytes.
    fn bytes(&mut self) -> Result<&'a [u8], ReadError> {
        let len = usize::try_from(self.var()?).map_err(|_| ReadError)?;
        let (value, rest) = self.0.split_at_checked(len).ok_or(ReadError)?;
        self.0 = rest;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReadError> {
        let (value, rest) = self.0.split_first_chunk().ok_or(ReadError)?;
        self.0 = rest;
        Ok(*value)
    }

    fn any(&mut self, depth: u32) -> Result<Any, ReadError> {
        if depth > MAX_DEPTH {
            return Err(ReadError);
        }
        // Counts are not trusted: each element read takes at least one byte.
        Ok(match self.byte()? {
            0 => Any::Null,
            1 => Any::Undefined,
            2 => Any::Bool(false),
            3 => Any::Bool(true),
            4 => Any::Number(f64::from_le_bytes(self.array()?)),
            5 => Any::BigInt(i64::from_le_bytes(self.array()?)),
            6 => Any::String(self.string()?.into()),
            7 => Any::Buffer(self.bytes()?.into()),
            8 => {
                let mut values = Vec::new();
                for _ in 0..self.var()? {
                    values.push(self.any(depth + 1)?);
                }
                Any::Array(values.into())
            }
            9 => {
                let mut entries = HashMap::new();
                for _ in 0..self.var()? {
                    let key = self.string()?.to_owned();
                    entries.insert(key, self.any(depth + 1)?);
                }
                Any::Map(Arc::new(entries))
            }
            _ => return Err(ReadError),
        })
    }
}

impl Encode for StateVector {
    fn encode_v1(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_var(&mut out, self.len() as u64);
        for (client, &clock) in self.iter() {
            write_var(&mut out, client.get());
            write_var(&mut out, clock.into());
        }
        out
    }
}

/// The deepest value an update carries.
const MAX_DEPTH: u32 = 1024;

/// False for a value nested deeper than an update carries.
fn write_any(out: &mut Vec<u8>, value: &Any, depth: u32) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Any::Null => out.push(0),
        Any::Undefined => out.push(1),
        Any::Bool(false) => out.push(2),
        Any::Bool(true) => out.push(3),
        Any::Number(number) => {
            out.push(4);
            out.extend_from_slice(&number.to_le_bytes());
        }
        Any::BigInt(number) => {
            out.push(5);
            out.extend_from_slice(&number.to_le_bytes());
        }
        Any::String(string) => {
            out.push(6);
            write_string(out, string);
        }
        Any::Buffer(bytes) => {
            out.push(7);
            write_var(out, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Any::Array(values) => {
            out.push(8);
            write_var(out, values.len() as u64);
            return values.iter().all(|v| write_any(out, v, depth + 1));
        }
        Any::Map(entries) => {
            out.push(9);
            write_var(out, entries.len() as u64);
            return entries.iter().all(|(key, v)| {
                write_string(out, key);
                write_any(out, v, depth + 1)
            });
        }
    }
    true
}

struct Entry {
    id: ID,
    root: Arc<str>,
    key: Arc<str>,
    value: Any,
}

pub struct Update(Vec<Entry>);

const MAGIC: &[u8] = b"exav-root-entries\0";

impl Decode for Update {
    fn decode_v1(data: &[u8]) -> Result<Self, ReadError> {
        let mut reader = Reader(data.strip_prefix(MAGIC).ok_or(ReadError)?);
        let mut entries = Vec::new();
        while !reader.0.is_empty() {
            let client = ClientID::new(reader.var()?);
            let clock = u32::try_from(reader.var()?).map_err(|_| ReadError)?;
            let root = reader.string()?.into();
            let key = reader.string()?.into();
            let value = reader.any(0)?;
            entries.push(Entry {
                id: ID::new(client, clock),
                root,
                key,
                value,
            });
        }
        Ok(Update(entries))
    }
}

impl TransactionMut<'_> {
    /// The entries this transaction added to root maps. Anything else it did
    /// makes the bytes ones that [`Update::decode_v1`] refuses.
    pub fn encode_update_v1(&self) -> Vec<u8> {
        let refused = Vec::new();
        if !self.delete_set().is_empty() {
            return refused;
        }
        let mut out = MAGIC.to_vec();
        let added = self.store.items.iter().filter(|i| self.has_added(&i.id));
        for item in added {
            let branch = &self.store.branches[item.parent as usize].handle;
            let (BranchID::Root(root), Kind::Map, Some(key), Content::Value(value)) =
                (branch.id(), branch.kind, &item.key, &item.content)
            else {
                return refused;
            };
            write_var(&mut out, item.id.client.get());
            write_var(&mut out, item.id.clock.into());
            write_string(&mut out, &root);
            write_string(&mut out, key);
            if !write_any(&mut out, value, 0) {
                return refused;
            }
        }
        out
    }

    /// Adds the entries this document does not have yet. Where the key is taken,
    /// the entry of the higher client id stays, as two yrs replicas that wrote
    /// the key without seeing each other would settle it.
    pub fn apply_update(&mut self, update: Update) -> Result<(), UpdateError> {
        for entry in update.0 {
            if entry.id.clock < self.store.state.get(&entry.id.client) {
                continue;
            }
            if entry.id.clock > self.store.state.get(&entry.id.client) {
                return Err(ReadError);
            }
            self.integrate_entry(entry.id, entry.root, entry.key, entry.value);
        }
        Ok(())
    }

    fn integrate_entry(&mut self, id: ID, root: Arc<str>, key: Arc<str>, value: Any) {
        let branch = self.root_index(root, Kind::Map);
        let older = self.store.branches[branch as usize].map.get(&key).copied();
        let lost = older.is_some_and(|older| {
            let older = &self.store.items[older as usize];
            !older.deleted && older.id.client > id.client
        });
        let item = self.store.add_item(Item {
            id,
            len: 1,
            units: 1,
            content: Content::Value(value),
            parent: branch,
            key: Some(key.clone()),
            older,
            prev: None,
            next: None,
            chunk: 0,
            deleted: false,
            collected: false,
        });
        if lost {
            self.delete(item);
        } else {
            self.store.branches[branch as usize]
                .map
                .insert(key.clone(), item);
            if let Some(older) = older {
                self.delete(older);
            }
        }
        self.add_changed(branch, Some(key));
    }
}
