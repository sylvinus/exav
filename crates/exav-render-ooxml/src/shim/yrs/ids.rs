//! Client and item identifiers, state vectors, id sets and snapshots.

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::ops::Range;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, PartialOrd, Ord, PartialEq, Eq, Hash)]
pub struct ClientID(u64);

impl ClientID {
    pub const fn new(value: u64) -> Self {
        ClientID(value)
    }

    pub const fn get(&self) -> u64 {
        self.0
    }

    /// A random 53-bit id.
    pub fn random() -> Self {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u8(0);
        ClientID(hasher.finish() & ((1 << 53) - 1))
    }
}

impl fmt::Debug for ClientID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientID({})", self.0)
    }
}

impl fmt::Display for ClientID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for ClientID {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ClientID {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        u64::deserialize(deserializer).map(ClientID)
    }
}

#[derive(Debug, Copy, Clone, PartialOrd, Ord, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ID {
    pub client: ClientID,
    pub clock: u32,
}

impl ID {
    pub fn new(client: ClientID, clock: u32) -> Self {
        ID { client, clock }
    }
}

impl fmt::Display for ID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}#{}>", self.client, self.clock)
    }
}

/// The next clock of every client seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateVector(BTreeMap<ClientID, u32>);

impl StateVector {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn get(&self, client: &ClientID) -> u32 {
        self.0.get(client).copied().unwrap_or(0)
    }

    pub fn contains(&self, id: &ID) -> bool {
        id.clock <= self.get(&id.client)
    }

    pub fn contains_client(&self, client: &ClientID) -> bool {
        self.0.contains_key(client)
    }

    pub fn set_max(&mut self, client: ClientID, clock: u32) {
        let entry = self.0.entry(client).or_insert(0);
        *entry = (*entry).max(clock);
    }

    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, ClientID, u32> {
        self.0.iter()
    }
}

/// Sorted, merged clock ranges of one client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdRanges(Vec<Range<u32>>);

impl IdRanges {
    pub fn ranges(&self) -> std::slice::Iter<'_, Range<u32>> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn insert(&mut self, range: Range<u32>) {
        if range.is_empty() {
            return;
        }
        // First range that ends at or after the new start, and the first beyond its end.
        let from = self.0.partition_point(|r| r.end < range.start);
        let to = from + self.0[from..].partition_point(|r| r.start <= range.end);
        if from == to {
            self.0.insert(from, range);
        } else {
            let start = range.start.min(self.0[from].start);
            let end = range.end.max(self.0[to - 1].end);
            self.0[from] = start..end;
            self.0.drain(from + 1..to);
        }
    }

    fn contains(&self, clock: u32) -> bool {
        let at = self.0.partition_point(|r| r.end <= clock);
        self.0.get(at).is_some_and(|r| r.start <= clock)
    }
}

/// A set of item ids. Cloning is cheap until one copy changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdSet(Arc<BTreeMap<ClientID, IdRanges>>);

impl IdSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn insert(&mut self, id: ID, len: u32) {
        Arc::make_mut(&mut self.0)
            .entry(id.client)
            .or_default()
            .insert(id.clock..id.clock.saturating_add(len));
    }

    pub fn contains(&self, id: &ID) -> bool {
        self.0
            .get(&id.client)
            .is_some_and(|ranges| ranges.contains(id.clock))
    }

    pub fn get(&self, client: &ClientID) -> Option<&IdRanges> {
        self.0.get(client)
    }

    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, ClientID, IdRanges> {
        self.0.iter()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub state_map: StateVector,
    pub delete_set: IdSet,
}

impl Snapshot {
    pub fn new(state_map: StateVector, delete_set: IdSet) -> Self {
        Snapshot {
            state_map,
            delete_set,
        }
    }
}
