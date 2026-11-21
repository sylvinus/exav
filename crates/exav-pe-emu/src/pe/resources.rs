//! The resource tree of a PE: directories of entries, each a subdirectory or
//! the data entry of one resource.
//!
//! What the tree is walked for is the caller's (an icon, a version resource, a
//! loader table); this reads a directory header, an entry and a data entry, maps
//! the RVA of the data, and counts the entries looked at against a budget. A
//! tree can list thousands of entries that point back at it, which a depth
//! limit alone leaves as an exponential walk.

use std::cell::Cell;

use super::header::{Window, le16, le32};
use super::map::RvaMap;

const HEADER: usize = 16;
const ENTRY: usize = 8;
/// The high bit of an entry's offset: it is a subdirectory.
const SUBDIRECTORY: u32 = 1 << 31;

/// A directory of the tree: where it is, and how many entries it lists, those
/// named first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directory {
    at: usize,
    pub named: usize,
    pub count: usize,
}

/// An entry of a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The id, or for a named entry the offset of its name.
    pub id: u32,
    target: u32,
}

impl Entry {
    /// Whether the entry is a subdirectory, and not a data entry.
    pub fn is_directory(&self) -> bool {
        self.target & SUBDIRECTORY != 0
    }
}

/// The data of a resource: where it is in the object, and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    pub offset: usize,
    pub size: u32,
}

/// A resource tree, read through a window.
pub struct Tree<'a, 'w> {
    window: &'a Window<'w>,
    map: RvaMap,
    root: usize,
    left: Cell<usize>,
}

impl<'a, 'w> Tree<'a, 'w> {
    /// The tree whose root directory is at `root` in the object, with `map` to
    /// place the data of the resources (the loader's reading), and `budget`
    /// entries that [`Tree::spend`] may take.
    pub fn new(window: &'a Window<'w>, map: RvaMap, root: usize, budget: usize) -> Tree<'a, 'w> {
        Tree {
            window,
            map,
            root,
            left: Cell::new(budget),
        }
    }

    /// The directory at `at`.
    pub fn directory_at(&self, at: usize) -> Option<Directory> {
        let d = (self.window)(at, HEADER);
        let named = usize::from(le16(&d, 12)?);
        Some(Directory {
            at,
            named,
            count: named + usize::from(le16(&d, 14)?),
        })
    }

    /// The root directory.
    pub fn root(&self) -> Option<Directory> {
        self.directory_at(self.root)
    }

    /// Entry `i` of `dir`, if the object holds it.
    pub fn entry(&self, dir: Directory, i: usize) -> Option<Entry> {
        let at = dir
            .at
            .checked_add(HEADER)?
            .checked_add(i.checked_mul(ENTRY)?)?;
        let e = (self.window)(at, ENTRY);
        Some(Entry {
            id: le32(&e, 0)?,
            target: le32(&e, 4)?,
        })
    }

    /// Where the subdirectory `entry` is. `None` if it is a data entry.
    pub fn subdirectory(&self, entry: Entry) -> Option<usize> {
        entry.is_directory().then(|| {
            self.root
                .checked_add((entry.target & !SUBDIRECTORY) as usize)
        })?
    }

    /// The data of the data entry `entry`. `None` if it is a subdirectory, or
    /// the object does not hold the data entry, or its address maps nowhere.
    pub fn leaf(&self, entry: Entry) -> Option<Leaf> {
        if entry.is_directory() {
            return None;
        }
        let at = self.root.checked_add(entry.target as usize)?;
        let d = (self.window)(at, ENTRY);
        Some(Leaf {
            offset: self.map.offset(le32(&d, 0)?)?,
            size: le32(&d, 4)?,
        })
    }

    /// Spend one entry of the budget; false once it is gone.
    pub fn spend(&self) -> bool {
        let left = self.left.get();
        self.left.set(left.saturating_sub(1));
        left > 0
    }
}
