//! The parts of yrs that only editing and syncing use: updates in yrs's own
//! bytes and undo. They are here so that the copied code compiles. Drawing calls
//! none of them; each panics if it is called.

use std::collections::HashSet;
use std::marker::PhantomData;
use std::sync::Arc;

use super::branch::Branch;
use super::store::Store;
use super::update::{Decode, ReadError, Update};
use super::{
    Any, ClientID, Doc, ID, IdRanges, IdSet, Map, MapPrelim, MapRef, Options as DocOptions, Origin,
    Out, StateVector, TransactionAcqError, TransactionMut,
};

#[cold]
pub(crate) fn absent(what: &str) -> ! {
    panic!("{what}: editing is not provided")
}

/// Block and type tags of an update.
pub mod tags {
    pub const BLOCK_GC_REF_NUMBER: u8 = 0;
    pub const BLOCK_ITEM_DELETED_REF_NUMBER: u8 = 1;
    pub const BLOCK_ITEM_JSON_REF_NUMBER: u8 = 2;
    pub const BLOCK_ITEM_BINARY_REF_NUMBER: u8 = 3;
    pub const BLOCK_ITEM_STRING_REF_NUMBER: u8 = 4;
    pub const BLOCK_ITEM_EMBED_REF_NUMBER: u8 = 5;
    pub const BLOCK_ITEM_FORMAT_REF_NUMBER: u8 = 6;
    pub const BLOCK_ITEM_TYPE_REF_NUMBER: u8 = 7;
    pub const BLOCK_ITEM_ANY_REF_NUMBER: u8 = 8;
    pub const BLOCK_ITEM_DOC_REF_NUMBER: u8 = 9;
    pub const BLOCK_SKIP_REF_NUMBER: u8 = 10;
    pub const HAS_RIGHT_ORIGIN: u8 = 0x40;
    pub const HAS_ORIGIN: u8 = 0x80;
    pub const HAS_PARENT_SUB: u8 = 0x20;
    pub const TYPE_REFS_ARRAY: u8 = 0;
    pub const TYPE_REFS_MAP: u8 = 1;
    pub const TYPE_REFS_TEXT: u8 = 2;
    pub const TYPE_REFS_XML_ELEMENT: u8 = 3;
    pub const TYPE_REFS_XML_FRAGMENT: u8 = 4;
    pub const TYPE_REFS_XML_HOOK: u8 = 5;
    pub const TYPE_REFS_XML_TEXT: u8 = 6;
    pub const TYPE_REFS_DOC: u8 = 9;
    pub const TYPE_REFS_UNDEFINED: u8 = 15;
}

pub mod read {
    #[derive(Debug)]
    pub enum Error {
        InvalidVarInt,
        EndOfBuffer(usize),
        UnexpectedValue,
        Custom(String),
    }

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }

    impl std::error::Error for Error {}

    impl From<std::collections::TryReserveError> for Error {
        fn from(error: std::collections::TryReserveError) -> Self {
            Error::Custom(error.to_string())
        }
    }

    impl From<serde_json::Error> for Error {
        fn from(error: serde_json::Error) -> Self {
            Error::Custom(error.to_string())
        }
    }

    pub trait Read {
        fn read_exact(&mut self, len: usize) -> Result<&[u8], Error>;

        fn read_f32(&mut self) -> Result<f32, Error> {
            super::absent("read_f32")
        }

        fn read_f64(&mut self) -> Result<f64, Error> {
            super::absent("read_f64")
        }

        fn read_i64(&mut self) -> Result<i64, Error> {
            super::absent("read_i64")
        }

        fn read_u8(&mut self) -> Result<u8, Error> {
            super::absent("read_u8")
        }

        fn read_string(&mut self) -> Result<&str, Error> {
            super::absent("read_string")
        }
    }
}

pub trait VarInt {}

impl VarInt for u8 {}
impl VarInt for u16 {}
impl VarInt for u32 {}
impl VarInt for u64 {}
impl VarInt for usize {}

pub trait Write {
    fn write_all(&mut self, buf: &[u8]);

    fn write_var<T: VarInt>(&mut self, _num: T) {
        absent("write_var")
    }
}

pub trait Decoder: read::Read {
    fn reset_ds_cur_val(&mut self);
    fn read_ds_clock(&mut self) -> Result<u32, read::Error>;
    fn read_ds_len(&mut self) -> Result<u32, read::Error>;
    fn read_left_id(&mut self) -> Result<ID, read::Error>;
    fn read_right_id(&mut self) -> Result<ID, read::Error>;
    fn read_client(&mut self) -> Result<ClientID, read::Error>;
    fn read_info(&mut self) -> Result<u8, read::Error>;
    fn read_parent_info(&mut self) -> Result<bool, read::Error>;
    fn read_type_ref(&mut self) -> Result<u8, read::Error>;
    fn read_len(&mut self) -> Result<u32, read::Error>;
    fn read_any(&mut self) -> Result<Any, read::Error>;
    fn read_json(&mut self) -> Result<Any, read::Error>;
    fn read_key(&mut self) -> Result<Arc<str>, read::Error>;
    fn read_to_end(&mut self) -> Result<&[u8], read::Error>;
}

pub struct DecoderV1<'a>(PhantomData<&'a [u8]>);

impl<'a> From<&'a [u8]> for DecoderV1<'a> {
    fn from(_: &'a [u8]) -> Self {
        DecoderV1(PhantomData)
    }
}

impl read::Read for DecoderV1<'_> {
    fn read_exact(&mut self, _len: usize) -> Result<&[u8], read::Error> {
        absent("read_exact")
    }
}

macro_rules! absent_decoder {
    ($($name:ident: $value:ty),*) => {
        impl Decoder for DecoderV1<'_> {
            fn reset_ds_cur_val(&mut self) {
                absent("reset_ds_cur_val")
            }
            $(fn $name(&mut self) -> Result<$value, read::Error> {
                absent(stringify!($name))
            })*
            fn read_to_end(&mut self) -> Result<&[u8], read::Error> {
                absent("read_to_end")
            }
        }
    };
}

absent_decoder!(
    read_ds_clock: u32, read_ds_len: u32, read_left_id: ID, read_right_id: ID,
    read_client: ClientID, read_info: u8, read_parent_info: bool, read_type_ref: u8,
    read_len: u32, read_any: Any, read_json: Any, read_key: Arc<str>
);

pub trait Encoder: Write + Sized {
    fn to_vec(self) -> Vec<u8> {
        absent("to_vec")
    }

    fn write_client(&mut self, _client: ClientID) {
        absent("write_client")
    }
}

pub struct EncoderV1;

impl EncoderV1 {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        EncoderV1
    }
}

impl Write for EncoderV1 {
    fn write_all(&mut self, _buf: &[u8]) {
        absent("write_all")
    }
}

impl Encoder for EncoderV1 {}

pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

impl<F: Fn() -> u64 + Send + Sync> Clock for F {
    fn now(&self) -> u64 {
        self()
    }
}

#[derive(Clone)]
pub struct StackItem<M>(PhantomData<M>);

impl<M> StackItem<M> {
    pub fn insertions(&self) -> &IdSet {
        absent("insertions")
    }
}

impl TransactionMut<'_> {
    pub fn events(&self) -> Option<()> {
        absent("events")
    }

    pub fn events_mut(&mut self) -> &mut () {
        absent("events_mut")
    }

    pub fn insert_set(&self) -> &IdSet {
        absent("insert_set")
    }
}

impl DocOptions {
    pub fn with_guid_and_client_id(_guid: Arc<str>, _client_id: ClientID) -> Self {
        absent("with_guid_and_client_id")
    }
}

impl Decode for StateVector {
    fn decode_v1(_: &[u8]) -> Result<Self, ReadError> {
        absent("StateVector::decode_v1")
    }
}

impl Branch {
    pub fn is_deleted(&self) -> bool {
        absent("is_deleted")
    }
}

impl Update {
    pub const EMPTY_V1: &'static [u8] = &[0, 0];

    pub fn state_vector(&self) -> StateVector {
        absent("state_vector")
    }

    pub fn encode_v1(&self) -> Vec<u8> {
        absent("Update::encode_v1")
    }

    pub fn merge_updates<I: IntoIterator<Item = Update>>(_updates: I) -> Update {
        absent("merge_updates")
    }
}

impl IdSet {
    pub fn len(&self) -> usize {
        absent("IdSet::len")
    }

    pub fn diff(&self, _other: &IdSet) -> IdSet {
        absent("IdSet::diff")
    }
}

impl IdRanges {
    pub fn len(&self) -> usize {
        self.ranges().len()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, std::ops::Range<u32>> {
        self.ranges()
    }
}

impl MapRef {
    /// The map at `key`, put there empty when there is none.
    pub fn get_or_init(&self, txn: &mut TransactionMut, key: &str) -> MapRef {
        match self.get(txn, key) {
            Some(Out::YMap(map)) => map,
            _ => self.insert(txn, key, MapPrelim::default()),
        }
    }
}

impl Doc {
    /// Kept until the document goes.
    pub fn observe_after_transaction_with<F>(
        &self,
        _key: &str,
        f: F,
    ) -> Result<(), TransactionAcqError>
    where
        F: Fn(&mut TransactionMut) + 'static,
    {
        self.observe_after_transaction(f)?.detach();
        Ok(())
    }
}

impl Store {
    /// Nothing is ever pending: there are no peers.
    pub fn pending_update(&self) -> Option<()> {
        None
    }

    pub fn pending_ds(&self) -> Option<()> {
        None
    }
}

pub struct Options<M> {
    pub capture_timeout_millis: u64,
    pub tracked_origins: HashSet<Origin>,
    pub capture_transaction: Option<()>,
    pub timestamp: Arc<dyn Clock>,
    pub init_undo_stack: Vec<StackItem<M>>,
    pub init_redo_stack: Vec<StackItem<M>>,
}

pub struct UndoManager<M>(PhantomData<M>);

impl<M> UndoManager<M> {
    pub fn with_options(_options: Options<M>) -> Self {
        absent("UndoManager")
    }

    pub fn expand_scope<T>(&mut self, _doc: &Doc, _scope: &T) {
        absent("expand_scope")
    }

    pub fn reset(&mut self) {
        absent("reset")
    }

    pub fn undo_blocking(&mut self) -> bool {
        absent("undo")
    }

    pub fn redo_blocking(&mut self) -> bool {
        absent("redo")
    }

    pub fn undo_stack(&self) -> &[StackItem<M>] {
        absent("undo_stack")
    }

    pub fn redo_stack(&self) -> &[StackItem<M>] {
        absent("redo_stack")
    }
}
