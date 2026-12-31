//! A plain in-memory document with the API of yrs 0.27.4, as far as the drawing
//! code uses it: one writer, no history, no merging, no network. With UTF-16
//! offsets, item ids, diffs and events follow yrs for the same operations.
//!
//! Parts of this module are adapted from yrs, MIT license,
//! Copyright (c) 2020 Bartosz Sypytkowski, Kevin Jahns.

/// An identifier in the form of a UUID, different at each call in a process. It
/// is not random: nothing drawn depends on it.
pub fn uuid_v4() -> std::sync::Arc<str> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let at = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("00000000-0000-4000-8000-{at:012x}").into()
}

mod absent;
mod any;
mod events;
mod ids;
mod map;
mod shared;
mod sticky;
mod store;
#[cfg(test)]
mod tests;
mod text;
mod txn;
mod update;

pub use any::Any;
pub use ids::{ClientID, ID, IdRanges, IdSet, Snapshot, StateVector};
pub use map::{Array, Map, MapIter};
pub use shared::{
    ArrayPrelim, ArrayRef, BranchID, DeepObservable, Delta, DeltaPrelim, EmbedPrelim, Hook, In,
    MapPrelim, MapRef, Observable, Out, Prelim, SharedRef, TextPrelim, TextRef, ToJson, Unused,
};
pub use sticky::{Assoc, IndexScope, IndexedSequence, Offset, StickyIndex};
pub use text::Text;
pub use text::Text as GetString;
pub use txn::{
    Doc, OffsetKind, Options, Origin, ReadTxn, Subscription, Transact, Transaction,
    TransactionAcqError, TransactionMut, WriteTxn,
};
pub use update::{ReadError, Update};

pub mod types {
    pub use super::absent::tags::{
        TYPE_REFS_ARRAY, TYPE_REFS_DOC, TYPE_REFS_MAP, TYPE_REFS_TEXT, TYPE_REFS_UNDEFINED,
        TYPE_REFS_XML_ELEMENT, TYPE_REFS_XML_FRAGMENT, TYPE_REFS_XML_HOOK, TYPE_REFS_XML_TEXT,
    };
    pub use super::events::{
        ArrayEvent, EntryChange, Event, Events, MapEvent, Path, PathSegment, TextEvent,
    };
    pub use super::shared::{AsPrelim, Attrs, DeepObservable, Delta, Observable, ToJson};

    pub mod text {
        pub use super::super::text::{ChangeKind, Diff, YChange};
    }
}

pub mod branch {
    pub use super::shared::{Branch, BranchID, BranchPtr};
}

pub mod block {
    pub use super::absent::tags::*;
    pub use super::ids::{ClientID, ID};
    pub use super::shared::{EmbedPrelim, Prelim, Unused};
}

pub mod updates {
    pub mod decoder {
        pub use super::super::absent::{Decoder, DecoderV1};
        pub use super::super::update::Decode;
    }
    pub mod encoder {
        pub use super::super::absent::{Encoder, EncoderV1};
        pub use super::super::update::Encode;
    }
}

pub mod encoding {
    pub use super::absent::read;

    pub mod write {
        pub use super::super::absent::{VarInt, Write};
    }
}

pub mod sync {
    pub mod time {
        pub use super::super::absent::Clock;
    }
}

pub mod undo {
    pub use super::absent::{Options, StackItem, UndoManager};
}

pub mod error {
    pub use super::update::UpdateError;
}
