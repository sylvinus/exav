// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::LinkedList;

use crate::xlsx_model::styles::{
    Alignment, Border, BorderEdge, BorderStyle, Color, Fill, Font, HAlign, PatternType, Protection,
    Theme, VAlign, Xf,
};
use crate::xlsx_model::{
    AnchorCell, AutoFilter, ChartRefKind, ConditionalFormatRule, DifferentialFormat, RunUnderline,
    TableStyleElement, TableStyleElementType,
};

use crate::xlsx::snapshot::growth::Growth;
use crate::xlsx::snapshot::header::{SnapshotHeader, SnapshotMode};
use crate::xlsx::snapshot::wire::{ChunkKind, Reader, Writer, frame};
use crate::xlsx::snapshot::yrs_split::{
    CausalState, SplitError, UpdateCursor, split_fallback_v1_bounded, split_update_v1_bounded,
};
use crate::xlsx::snapshot::{SnapshotBudget, SnapshotError, SnapshotProgress, SnapshotResult};

use super::*;

pub(crate) trait Codec: Sized + Send + Sync + 'static {
    fn write(&self, w: &mut Writer);
    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self>;

    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        r.atomic::<Self>()
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>()
    }

    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        let start = r.position;
        let mut reader = Reader::new(&r.payload[start..]);
        Self::read(&mut reader)?;
        let bytes = r.payload.len() - start - reader.rest().len();
        r.cost = r.cost.saturating_add(bytes);
        r.position += bytes;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CalculationSettings(pub DateSystem, pub Option<bool>, pub bool);

impl Codec for CalculationSettings {
    fn write(&self, w: &mut Writer) {
        let date = match self.0 {
            DateSystem::V1900 => 0,
            DateSystem::V1904 => 1,
        };
        let precision = if self.1 == Some(false) { 2 } else { 0 };
        let iterate = if self.2 { 4 } else { 0 };
        w.u8(date | precision | iterate);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        let settings = r.u8()?;
        if settings > 7 {
            return Err(SnapshotError::new("invalid snapshot calculation settings"));
        }
        let date = if settings & 1 == 0 {
            DateSystem::V1900
        } else {
            DateSystem::V1904
        };
        let precision = (settings & 2 != 0).then_some(false);
        let iterate = settings & 4 != 0;
        Ok(Self(date, precision, iterate))
    }
}

const DECODE_PENDING: &str = "authority base decoding is pending";
const DECODE_RESERVATION: usize = 128;

fn preparation_cost<T>() -> usize {
    std::mem::size_of::<T>().saturating_add(96)
}

fn field_decode_cost<S, T: Codec>(_field: impl FnOnce(&S) -> &T) -> usize {
    T::decode_cost()
}

fn map_entry_cost<K, V>() -> usize {
    std::mem::size_of::<(K, V)>().saturating_add(64)
}

type DecodeKey = (usize, std::any::TypeId);
type DecodeValue = Box<dyn std::any::Any + Send + Sync>;

#[derive(Default)]
pub(crate) struct BaseDecode {
    record: Option<(u64, usize)>,
    ready: BTreeMap<DecodeKey, (usize, DecodeValue)>,
    pending: BTreeMap<DecodeKey, DecodeValue>,
    started: BTreeSet<DecodeKey>,
}

impl BaseDecode {
    pub(crate) fn is_pending_for(&self, record: (u64, usize)) -> SnapshotResult<bool> {
        if self.record.is_some_and(|saved| saved != record) {
            return Err(SnapshotError::new(
                "snapshot decoder belongs to another record",
            ));
        }
        Ok(self.record.is_some())
    }

    fn bind(&mut self, record: (u64, usize)) -> SnapshotResult<()> {
        self.is_pending_for(record)?;
        self.record = Some(record);
        Ok(())
    }

}

pub(crate) struct DecodePreflight<'a> {
    payload: &'a [u8],
    position: usize,
    cost: usize,
    complete: bool,
    state: &'a BaseDecode,
}

impl<'a> DecodePreflight<'a> {
    fn new(payload: &'a [u8], position: usize, state: &'a BaseDecode) -> Self {
        Self {
            payload,
            position,
            cost: 0,
            complete: true,
            state,
        }
    }

    fn value<T: Codec>(&mut self) -> SnapshotResult<()> {
        if !self.complete {
            return Ok(());
        }
        let key = (self.position, std::any::TypeId::of::<T>());
        if let Some((end, _)) = self.state.ready.get(&key) {
            self.position = *end;
            return Ok(());
        }
        let mut child = Self::new(self.payload, self.position, self.state);
        if !self.state.started.contains(&key) {
            child.cost = preparation_cost::<T>();
        }
        T::preflight(&mut child)?;
        self.cost = self.cost.max(child.cost);
        self.position = child.position;
        self.complete = child.complete;
        Ok(())
    }

    fn field<S, T: Codec>(&mut self, _field: impl FnOnce(&S) -> &T) -> SnapshotResult<()> {
        self.value::<T>()
    }

    fn tag(&mut self) -> SnapshotResult<u8> {
        let tag = Reader::new(&self.payload[self.position..]).u8()?;
        self.position += 1;
        Ok(tag)
    }
}

pub(crate) struct BoundedReader<'a> {
    payload: &'a [u8],
    position: usize,
    remaining: usize,
    elements: usize,
    max_elements: usize,
    state: &'a mut BaseDecode,
}

pub(crate) fn preflight_record<T: Codec>(
    state: &BaseDecode,
    record: (u64, usize),
    budget: SnapshotBudget,
) -> SnapshotResult<()> {
    state.is_pending_for(record)?;
    if budget.max_bytes() < 256 {
        return Err(SnapshotError::new(
            "snapshot decoding byte budget is too small",
        ));
    }
    if DECODE_RESERVATION.saturating_add(T::decode_cost()) > budget.max_bytes() {
        return Err(SnapshotError::new(
            "snapshot decoding exceeds advance byte budget",
        ));
    }
    Ok(())
}

pub(crate) fn decode_record<T: Codec>(
    state: &mut BaseDecode,
    record: (u64, usize),
    payload: &[u8],
    budget: SnapshotBudget,
) -> SnapshotResult<Option<(T, usize)>> {
    preflight_record::<T>(state, record, budget)?;
    state.bind(record)?;
    let mut reader = BoundedReader {
        payload,
        position: 0,
        remaining: budget.max_bytes() - DECODE_RESERVATION,
        elements: 0,
        max_elements: budget.max_records(),
        state,
    };
    let result = reader.value::<T>();
    crate::xlsx::snapshot::step::record(1, budget.max_bytes() - reader.remaining);
    match result {
        Ok(value) => {
            let position = reader.position;
            *reader.state = BaseDecode::default();
            Ok(Some((value, position)))
        }
        Err(failure) if failure.to_string() == DECODE_PENDING => Ok(None),
        Err(failure) => Err(failure),
    }
}

impl BoundedReader<'_> {
    fn pending<T>() -> SnapshotResult<T> {
        Err(SnapshotError::new(DECODE_PENDING))
    }

    fn atomic<T: Codec>(&mut self) -> SnapshotResult<T> {
        let mut reader = Reader::new(&self.payload[self.position..]);
        let value = T::read(&mut reader)?;
        let bytes = self.payload.len() - self.position - reader.rest().len();
        if bytes > self.remaining {
            return Self::pending();
        }
        self.remaining -= bytes;
        self.position += bytes;
        Ok(value)
    }

    fn prepare<T: Codec>(&mut self) -> SnapshotResult<()> {
        let key = (self.position, std::any::TypeId::of::<T>());
        if let Some((end, _)) = self.state.ready.get(&key) {
            self.position = *end;
            return Ok(());
        }
        if !self.state.started.contains(&key) {
            let cost = preparation_cost::<T>();
            if cost > self.remaining {
                return Self::pending();
            }
            self.remaining -= cost;
            self.state.started.insert(key);
            #[cfg(any())]
            crate::xlsx::snapshot::step::allocate(cost);
        }
        let value = T::read_bounded(self)?;
        self.state.started.remove(&key);
        self.state
            .ready
            .insert(key, (self.position, Box::new(value)));
        Ok(())
    }

    fn field<S, T: Codec>(&mut self, _field: impl FnOnce(&S) -> &T) -> SnapshotResult<()> {
        self.prepare::<T>()
    }

    fn take<T: Codec>(&mut self) -> SnapshotResult<T> {
        let key = (self.position, std::any::TypeId::of::<T>());
        let (end, value) = self
            .state
            .ready
            .remove(&key)
            .ok_or_else(|| SnapshotError::new("authority base decoded field is missing"))?;
        self.position = end;
        value
            .downcast::<T>()
            .map(|value| *value)
            .map_err(|_| SnapshotError::new("authority base decoded field has the wrong type"))
    }

    fn value<T: Codec>(&mut self) -> SnapshotResult<T> {
        let start = self.position;
        self.prepare::<T>()?;
        self.position = start;
        self.take::<T>()
    }

    fn string(&mut self) -> SnapshotResult<String> {
        let key = (self.position, std::any::TypeId::of::<String>());
        let (end, mut offset, mut value) = if let Some(value) = self.state.pending.remove(&key) {
            *value.downcast::<(usize, usize, String)>().map_err(|_| {
                SnapshotError::new("authority base string cursor has the wrong type")
            })?
        } else {
            let length = self.atomic::<usize>()?;
            let end = self
                .position
                .checked_add(length)
                .filter(|end| *end <= self.payload.len())
                .ok_or_else(|| SnapshotError::new("authority base string is truncated"))?;
            (end, self.position, String::with_capacity(length))
        };
        let limit = end.min(offset.saturating_add(self.remaining / 3));
        let chunk = &self.payload[offset..limit];
        let text = match std::str::from_utf8(chunk) {
            Ok(text) => text,
            Err(failure) if failure.error_len().is_none() && limit < end => {
                std::str::from_utf8(&chunk[..failure.valid_up_to()])
                    .map_err(|_| SnapshotError::new("authority base string is invalid UTF-8"))?
            }
            Err(_) => return Err(SnapshotError::new("authority base string is invalid UTF-8")),
        };
        value.push_str(text);
        offset += text.len();
        self.remaining -= text.len() * 3;
        #[cfg(any())]
        {
            crate::xlsx::snapshot::step::allocate(text.len());
            crate::xlsx::snapshot::step::scan(text.len() * 2);
        }
        if offset != end {
            self.state
                .pending
                .insert(key, Box::new((end, offset, value)));
            return Self::pending();
        }
        self.position = end;
        Ok(value)
    }
}

macro_rules! primitive_codec {
    ($ty:ty, $method:ident) => {
        impl Codec for $ty {
            fn write(&self, w: &mut Writer) {
                w.$method(*self);
            }

            fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
                r.$method()
            }
        }
    };
}

primitive_codec!(bool, bool);
primitive_codec!(u8, u8);
primitive_codec!(u32, var_u32);
primitive_codec!(u64, var_u64);
primitive_codec!(usize, var_usize);
primitive_codec!(i64, var_i64);
primitive_codec!(f64, f64);

impl Codec for u16 {
    fn write(&self, w: &mut Writer) {
        w.var_u32(u32::from(*self));
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        u16::try_from(r.var_u32()?)
            .map_err(|_| SnapshotError::new("snapshot integer overflows u16"))
    }
}

impl Codec for i32 {
    fn write(&self, w: &mut Writer) {
        w.var_i64(i64::from(*self));
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        i32::try_from(r.var_i64()?)
            .map_err(|_| SnapshotError::new("snapshot integer overflows i32"))
    }
}

impl Codec for String {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        let key = (r.position, std::any::TypeId::of::<Self>());
        let (end, offset) = if let Some(value) = r.state.pending.get(&key) {
            let (end, offset, _) =
                value
                    .downcast_ref::<(usize, usize, String)>()
                    .ok_or_else(|| {
                        SnapshotError::new("authority base string cursor has the wrong type")
                    })?;
            (*end, *offset)
        } else {
            let mut reader = Reader::new(&r.payload[r.position..]);
            let length = reader.var_usize()?;
            let offset = r.payload.len() - reader.rest().len();
            let end = offset
                .checked_add(length)
                .filter(|end| *end <= r.payload.len())
                .ok_or_else(|| SnapshotError::new("authority base string is truncated"))?;
            r.cost = r.cost.saturating_add(offset - r.position);
            (end, offset)
        };
        if offset < end {
            let width = match r.payload[offset] {
                0..=0x7f => 1,
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return Err(SnapshotError::new("authority base string is invalid UTF-8")),
            };
            r.cost = r.cost.saturating_add(width * 3);
        }
        r.position = end;
        Ok(())
    }

    fn write(&self, w: &mut Writer) {
        w.str(self);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        Ok(r.str()?.to_owned())
    }

    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        r.string()
    }
}

impl<T: Codec> Codec for Option<T> {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        match r.tag()? {
            0 => r.cost = r.cost.saturating_add(1),
            1 => {
                let mut child = DecodePreflight::new(r.payload, r.position, r.state);
                child.value::<T>()?;
                r.cost = r.cost.max(1usize.saturating_add(child.cost));
                r.position = child.position;
                r.complete = child.complete;
            }
            _ => return Err(SnapshotError::new("invalid snapshot option")),
        }
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(1usize.saturating_add(T::decode_cost()))
    }

    fn write(&self, w: &mut Writer) {
        w.option(self.as_ref(), |w, value| value.write(w));
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        r.option(T::read)
    }

    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        match r.atomic::<u8>()? {
            0 => Ok(None),
            1 => r.value::<T>().map(Some),
            _ => Err(SnapshotError::new("invalid snapshot option")),
        }
    }
}

impl<T: Codec> Codec for Vec<T> {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        let key = (r.position, std::any::TypeId::of::<Self>());
        let remaining = if let Some(value) = r.state.pending.get(&key) {
            let state = value.downcast_ref::<VectorDecode<T>>().ok_or_else(|| {
                SnapshotError::new("authority base vector cursor has the wrong type")
            })?;
            r.position = state.offset;
            state.count - state.values.len()
        } else {
            let mut reader = Reader::new(&r.payload[r.position..]);
            let count = reader.var_usize()?;
            let offset = r.payload.len() - reader.rest().len();
            if count > r.payload.len() - offset {
                return Err(SnapshotError::new("authority base vector is truncated"));
            }
            r.cost = r.cost.saturating_add(offset - r.position);
            r.position = offset;
            count
        };
        if remaining != 0 {
            let mut child = DecodePreflight::new(r.payload, r.position, r.state);
            child.value::<T>()?;
            r.cost = r
                .cost
                .max(std::mem::size_of::<T>().saturating_add(child.cost));
            r.position = child.position;
            r.complete = child.complete && remaining == 1;
        }
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(std::mem::size_of::<T>().saturating_add(T::decode_cost()))
    }

    fn write(&self, w: &mut Writer) {
        w.var_usize(self.len());
        for value in self {
            value.write(w);
        }
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        let count = r.var_usize()?;
        if count > r.clone().rest().len() {
            return Err(SnapshotError::new("snapshot payload is truncated"));
        }
        let mut values = Vec::new();
        for _ in 0..count {
            values.push(T::read(r)?);
        }
        Ok(values)
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        let key = (r.position, std::any::TypeId::of::<Self>());
        let mut state = if let Some(state) = r.state.pending.remove(&key) {
            *state.downcast::<VectorDecode<T>>().map_err(|_| {
                SnapshotError::new("authority base vector cursor has the wrong type")
            })?
        } else {
            let count = r.atomic::<usize>()?;
            if count > r.payload.len() - r.position {
                return Err(SnapshotError::new("authority base vector is truncated"));
            }
            VectorDecode {
                values: Vec::new(),
                count,
                offset: r.position,
            }
        };
        r.position = state.offset;
        while state.values.len() < state.count {
            let before = r.elements;
            let value = if before == r.max_elements || std::mem::size_of::<T>() > r.remaining {
                BoundedReader::pending()
            } else {
                r.remaining -= std::mem::size_of::<T>();
                r.value::<T>()
            };
            match value {
                Ok(value) => {
                    state.values.push(value);
                    state.offset = r.position;
                    r.elements = r.elements.max(before + 1);
                }
                Err(failure) => {
                    r.state.pending.insert(key, Box::new(state));
                    return Err(failure);
                }
            }
        }
        Ok(state.values)
    }
}

struct VectorDecode<T> {
    values: Vec<T>,
    count: usize,
    offset: usize,
}

impl<K: Codec + Ord, V: Codec> Codec for BTreeMap<K, V> {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        let key = (r.position, std::any::TypeId::of::<Self>());
        let remaining = if let Some(value) = r.state.pending.get(&key) {
            let state = value
                .downcast_ref::<(Self, usize, usize)>()
                .ok_or_else(|| {
                    SnapshotError::new("authority base map cursor has the wrong type")
                })?;
            r.position = state.2;
            state.1 - state.0.len()
        } else {
            let mut reader = Reader::new(&r.payload[r.position..]);
            let count = reader.var_usize()?;
            let offset = r.payload.len() - reader.rest().len();
            if count > r.payload.len() - offset {
                return Err(SnapshotError::new("authority base map is truncated"));
            }
            r.cost = r.cost.saturating_add(offset - r.position);
            r.position = offset;
            count
        };
        if remaining != 0 {
            let mut child = DecodePreflight::new(r.payload, r.position, r.state);
            child.value::<(K, V)>()?;
            r.cost = r
                .cost
                .max(map_entry_cost::<K, V>().saturating_add(child.cost));
            r.position = child.position;
            r.complete = child.complete && remaining == 1;
        }
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>()
            .max(map_entry_cost::<K, V>().saturating_add(<(K, V)>::decode_cost()))
    }

    fn write(&self, w: &mut Writer) {
        w.var_usize(self.len());
        for (key, value) in self {
            key.write(w);
            value.write(w);
        }
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        let count = r.var_usize()?;
        if count > r.clone().rest().len() {
            return Err(SnapshotError::new("snapshot payload is truncated"));
        }
        let mut values = Self::new();
        for _ in 0..count {
            let key = K::read(r)?;
            if values
                .last_key_value()
                .is_some_and(|(last, _)| last >= &key)
            {
                return Err(SnapshotError::new("snapshot map keys are not increasing"));
            }
            values.insert(key, V::read(r)?);
        }
        Ok(values)
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        let key = (r.position, std::any::TypeId::of::<Self>());
        let mut state = if let Some(state) = r.state.pending.remove(&key) {
            *state
                .downcast::<(Self, usize, usize)>()
                .map_err(|_| SnapshotError::new("authority base map cursor has the wrong type"))?
        } else {
            let count = r.atomic::<usize>()?;
            if count > r.payload.len() - r.position {
                return Err(SnapshotError::new("authority base map is truncated"));
            }
            (Self::new(), count, r.position)
        };
        r.position = state.2;
        while state.0.len() < state.1 {
            let before = r.elements;
            let cost = map_entry_cost::<K, V>();
            let entry = if before == r.max_elements || cost > r.remaining {
                BoundedReader::pending()
            } else {
                r.remaining -= cost;
                r.value::<(K, V)>()
            };
            match entry {
                Ok((key, value)) => {
                    if state
                        .0
                        .last_key_value()
                        .is_some_and(|(last, _)| last >= &key)
                    {
                        return Err(SnapshotError::new("snapshot map keys are not increasing"));
                    }
                    state.0.insert(key, value);
                    state.2 = r.position;
                    r.elements = r.elements.max(before + 1);
                }
                Err(failure) => {
                    r.state.pending.insert(key, Box::new(state));
                    return Err(failure);
                }
            }
        }
        Ok(state.0)
    }
}

impl<A: Codec, B: Codec> Codec for (A, B) {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        r.value::<A>()?;
        r.value::<B>()
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>()
            .max(A::decode_cost())
            .max(B::decode_cost())
    }

    fn write(&self, w: &mut Writer) {
        let (first, second) = self;
        first.write(w);
        second.write(w);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        Ok((A::read(r)?, B::read(r)?))
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        let start = r.position;
        r.prepare::<A>()?;
        r.prepare::<B>()?;
        r.position = start;
        Ok((r.take::<A>()?, r.take::<B>()?))
    }
}

macro_rules! struct_codec {
    ($ty:ident { $($field:ident),+ $(,)? } $(; $default:ident = $value:expr)*) => {
        impl Codec for $ty {
            fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
                $(r.field(|value: &Self| &value.$field)?;)+
                Ok(())
            }

            fn decode_cost() -> usize {
                preparation_cost::<Self>()$(.max(field_decode_cost(|value: &Self| &value.$field)))+
            }

            fn write(&self, w: &mut Writer) {
                let $ty { $($field),+ $(, $default: _)* } = self;
                $($field.write(w);)+
            }

            fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
                Ok(Self { $($field: Codec::read(r)?),+ $(, $default: $value)* })
            }

            fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
                let start = r.position;
                $(r.field(|value: &Self| &value.$field)?;)+
                r.position = start;
                Ok(Self { $($field: r.take()?),+ $(, $default: $value)* })
            }
        }
    };
}

macro_rules! enum_codec {
    ($ty:ident { $($variant:ident = $tag:literal),+ $(,)? }) => {
        impl Codec for $ty {
            fn write(&self, w: &mut Writer) {
                w.u8(match self { $(Self::$variant => $tag),+ });
            }

            fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
                match r.u8()? {
                    $($tag => Ok(Self::$variant),)+
                    _ => Err(SnapshotError::new(concat!("invalid snapshot ", stringify!($ty)))),
                }
            }
        }
    };
}

impl Codec for SheetOrderEntry {
    fn write(&self, w: &mut Writer) {
        let Self { before, after } = self;
        w.u8(0);
        before.write(w);
        after.write(w);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        if r.u8()? != 0 {
            return Err(SnapshotError::new("invalid recovery sheet-order entry"));
        }
        Ok(Self {
            before: Codec::read(r)?,
            after: Codec::read(r)?,
        })
    }
}

impl Codec for SheetOrderHistory {
    fn write(&self, w: &mut Writer) {
        let Self { undo, redo } = self;
        w.u8(0);
        undo.write(w);
        redo.write(w);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        if r.u8()? != 0 {
            return Err(SnapshotError::new("invalid recovery sheet-order history"));
        }
        Ok(Self {
            undo: Codec::read(r)?,
            redo: Codec::read(r)?,
        })
    }
}

enum_codec!(DateSystem { V1900 = 0, V1904 = 1 });
enum_codec!(BorderStyle {
    Thin = 0, Medium = 1, Thick = 2, Dashed = 3, Dotted = 4, Double = 5, Hair = 6,
    MediumDashed = 7, DashDot = 8, MediumDashDot = 9, DashDotDot = 10,
    MediumDashDotDot = 11, SlantDashDot = 12,
});
enum_codec!(PatternType {
    Gray125 = 0, Gray0625 = 1, MediumGray = 2, DarkGray = 3, LightGray = 4,
    DarkHorizontal = 5, DarkVertical = 6, DarkDown = 7, DarkUp = 8, DarkGrid = 9,
    DarkTrellis = 10, LightHorizontal = 11, LightVertical = 12, LightDown = 13,
    LightUp = 14, LightGrid = 15, LightTrellis = 16,
});
enum_codec!(HAlign {
    General = 0, Left = 1, Center = 2, Right = 3, Fill = 4, Justify = 5,
    CenterContinuous = 6, Distributed = 7,
});
enum_codec!(VAlign { Top = 0, Center = 1, Bottom = 2, Justify = 3, Distributed = 4 });
// none and single keep the bytes of the boolean they replace.
enum_codec!(RunUnderline {
    None = 0, Single = 1, Double = 2, SingleAccounting = 3, DoubleAccounting = 4,
});
enum_codec!(AnchorEditAs { TwoCell = 0, OneCell = 1, Absolute = 2 });
enum_codec!(ChartRefKind {
    SeriesName = 0, Categories = 1, Values = 2, BubbleSize = 3, Title = 4,
    DataLabels = 5, Other = 6,
});

impl Codec for SheetId {
    fn write(&self, w: &mut Writer) {
        let SheetId(value) = self;
        value.write(w);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        Ok(Self(r.var_u32()?))
    }
}

pub(crate) type ConditionalFormatSnapshot =
    (Vec<DifferentialFormat>, Vec<Vec<ConditionalFormatting>>);

struct_codec!(DifferentialFormat {
    font_color,
    bold,
    italic,
    fill
});
struct_codec!(ConditionalFormatRule {
    id,
    rule_type,
    operator,
    formulas,
    priority,
    dxf_id,
    format,
    raw_xml
});
struct_codec!(ConditionalFormatting { sqref, rules });

/// A conditional formats record as laid out before italic, which it reads as
/// absent.
pub(crate) type LegacyConditionalFormatSnapshot = (
    Vec<LegacyDifferentialFormat>,
    Vec<Vec<LegacyConditionalFormatting>>,
);

/// `DifferentialFormat` as laid out before italic.
pub(crate) struct LegacyDifferentialFormat {
    font_color: Option<String>,
    bold: Option<bool>,
    fill: Option<String>,
}
struct_codec!(LegacyDifferentialFormat {
    font_color,
    bold,
    fill
});

pub(crate) struct LegacyConditionalFormatRule {
    id: String,
    rule_type: String,
    operator: Option<String>,
    formulas: Vec<String>,
    priority: u32,
    dxf_id: Option<u32>,
    format: LegacyDifferentialFormat,
    raw_xml: Option<String>,
}
struct_codec!(LegacyConditionalFormatRule {
    id,
    rule_type,
    operator,
    formulas,
    priority,
    dxf_id,
    format,
    raw_xml
});

pub(crate) struct LegacyConditionalFormatting {
    sqref: String,
    rules: Vec<LegacyConditionalFormatRule>,
}
struct_codec!(LegacyConditionalFormatting { sqref, rules });

impl From<&DifferentialFormat> for LegacyDifferentialFormat {
    fn from(format: &DifferentialFormat) -> Self {
        Self {
            font_color: format.font_color.clone(),
            bold: format.bold,
            fill: format.fill.clone(),
        }
    }
}

impl From<LegacyDifferentialFormat> for DifferentialFormat {
    fn from(format: LegacyDifferentialFormat) -> Self {
        let LegacyDifferentialFormat {
            font_color,
            bold,
            fill,
        } = format;
        Self {
            font_color,
            bold,
            italic: None,
            fill,
        }
    }
}

impl From<&ConditionalFormatting> for LegacyConditionalFormatting {
    fn from(formatting: &ConditionalFormatting) -> Self {
        Self {
            sqref: formatting.sqref.clone(),
            rules: formatting
                .rules
                .iter()
                .map(|rule| LegacyConditionalFormatRule {
                    id: rule.id.clone(),
                    rule_type: rule.rule_type.clone(),
                    operator: rule.operator.clone(),
                    formulas: rule.formulas.clone(),
                    priority: rule.priority,
                    dxf_id: rule.dxf_id,
                    format: (&rule.format).into(),
                    raw_xml: rule.raw_xml.clone(),
                })
                .collect(),
        }
    }
}

impl From<LegacyConditionalFormatting> for ConditionalFormatting {
    fn from(formatting: LegacyConditionalFormatting) -> Self {
        Self {
            sqref: formatting.sqref,
            rules: formatting
                .rules
                .into_iter()
                .map(|rule| ConditionalFormatRule {
                    id: rule.id,
                    rule_type: rule.rule_type,
                    operator: rule.operator,
                    formulas: rule.formulas,
                    priority: rule.priority,
                    dxf_id: rule.dxf_id,
                    format: rule.format.into(),
                    raw_xml: rule.raw_xml,
                })
                .collect(),
        }
    }
}

/// The current reading of a conditional formats record laid out before italic.
pub(crate) fn released_conditional_formats(
    (dxfs, formats): LegacyConditionalFormatSnapshot,
) -> ConditionalFormatSnapshot {
    (
        dxfs.into_iter().map(Into::into).collect(),
        formats
            .into_iter()
            .map(|sheet| sheet.into_iter().map(Into::into).collect())
            .collect(),
    )
}

/// Whether a conditional formats record holding `dxfs` and `formats` needs the
/// layout with italic. One without keeps the layout releases before it read.
pub(crate) fn sets_italic<'a>(
    dxfs: &[DifferentialFormat],
    mut formats: impl Iterator<Item = &'a ConditionalFormatting>,
) -> bool {
    dxfs.iter().any(|dxf| dxf.italic.is_some())
        || formats.any(|formatting| {
            formatting
                .rules
                .iter()
                .any(|rule| rule.format.italic.is_some())
        })
}

/// Writes `dxfs` and `formats` in the layout before italic.
pub(crate) fn write_released_conditional_formats<'a>(
    w: &mut Writer,
    dxfs: &[DifferentialFormat],
    formats: impl ExactSizeIterator<Item = &'a [ConditionalFormatting]>,
) {
    let dxfs = dxfs
        .iter()
        .map(Into::into)
        .collect::<Vec<LegacyDifferentialFormat>>();
    dxfs.write(w);
    w.var_usize(formats.len());
    for sheet in formats {
        let sheet = sheet
            .iter()
            .map(Into::into)
            .collect::<Vec<LegacyConditionalFormatting>>();
        sheet.write(w);
    }
}
struct_codec!(AutoFilter {
    range,
    raw_xml,
    source_count,
    filter_columns,
    has_sort_state
});

struct_codec!(CellRef {
    row,
    col,
    abs_row,
    abs_col
});
struct_codec!(CellRange { start, end });
struct_codec!(FreezePane {
    rows,
    cols,
    top_left
});
struct_codec!(DefinedName {
    name,
    formula,
    local_sheet,
    hidden
});
struct_codec!(Table {
    name,
    sheet,
    range,
    header_rows,
    totals_rows,
    columns
}; style = Vec::new());
enum_codec!(TableStyleElementType {
    WholeTable = 0, FirstColumnStripe = 1, SecondColumnStripe = 2, FirstRowStripe = 3,
    SecondRowStripe = 4, LastColumn = 5, FirstColumn = 6, HeaderRow = 7, TotalRow = 8,
    FirstHeaderCell = 9, LastHeaderCell = 10, FirstTotalCell = 11, LastTotalCell = 12,
});
struct_codec!(TableStyleElement { kind, size, format });

/// A table as a `STYLED_TABLE_TAG` record lays it out: its `Table` record,
/// then its style.
pub(crate) type StyledTable = (Table, Vec<TableStyleElement>);

pub(crate) fn styled_table((table, style): StyledTable) -> Table {
    Table { style, ..table }
}
struct_codec!(Hyperlink {
    range,
    external_target,
    location,
    tooltip,
    display
});
struct_codec!(SheetFormat {
    default_row_height_pt,
    custom_height,
    zero_height,
    default_col_width,
    base_col_width
}; hide_gridlines = false);

/// `SheetFormat` as laid out before column defaults, which it reads as absent.
pub(super) struct LegacyFormat {
    default_row_height_pt: Option<f64>,
    custom_height: bool,
    zero_height: bool,
}
struct_codec!(LegacyFormat {
    default_row_height_pt,
    custom_height,
    zero_height
});

impl From<&SheetFormat> for LegacyFormat {
    fn from(format: &SheetFormat) -> Self {
        Self {
            default_row_height_pt: format.default_row_height_pt,
            custom_height: format.custom_height,
            zero_height: format.zero_height,
        }
    }
}

impl From<LegacyFormat> for SheetFormat {
    fn from(format: LegacyFormat) -> Self {
        Self {
            default_row_height_pt: format.default_row_height_pt,
            custom_height: format.custom_height,
            zero_height: format.zero_height,
            ..Self::default()
        }
    }
}
struct_codec!(ColStyle { first, last, xf });
struct_codec!(HiddenDimensions {
    col_widths,
    row_heights
});
struct_codec!(Font {
    name,
    size_pt,
    bold,
    italic,
    underline,
    strike,
    color
});
struct_codec!(BorderEdge { style, color });
struct_codec!(Border {
    left,
    right,
    top,
    bottom
});
struct_codec!(Alignment {
    h,
    v,
    wrap_text,
    shrink_to_fit,
    text_rotation,
    indent,
    relative_indent,
    justify_last_line,
    reading_order
});
struct_codec!(Protection { locked, hidden });

/// `Alignment` as laid out before format facets.
struct LegacyAlignment {
    h: Option<HAlign>,
    v: Option<VAlign>,
    wrap_text: bool,
    shrink_to_fit: bool,
}
struct_codec!(LegacyAlignment {
    h,
    v,
    wrap_text,
    shrink_to_fit
});

/// `Xf` as laid out before format facets, which it reads as absent.
pub(crate) struct LegacyXf {
    font: Option<u32>,
    fill: Option<u32>,
    border: Option<u32>,
    num_fmt_id: Option<u16>,
    alignment: Option<LegacyAlignment>,
}
struct_codec!(LegacyXf {
    font,
    fill,
    border,
    num_fmt_id,
    alignment
});

impl From<&Xf> for LegacyXf {
    fn from(xf: &Xf) -> Self {
        let alignment = xf.alignment.as_ref();
        Self {
            font: xf.font,
            fill: xf.fill,
            border: xf.border,
            num_fmt_id: xf.num_fmt_id,
            alignment: alignment.map(|alignment| LegacyAlignment {
                h: alignment.h,
                v: alignment.v,
                wrap_text: alignment.wrap_text,
                shrink_to_fit: alignment.shrink_to_fit,
            }),
        }
    }
}

impl From<LegacyXf> for Xf {
    fn from(xf: LegacyXf) -> Self {
        let LegacyXf {
            font,
            fill,
            border,
            num_fmt_id,
            alignment,
        } = xf;
        Self {
            font,
            fill,
            border,
            num_fmt_id,
            alignment: alignment.map(|alignment| Alignment {
                h: alignment.h,
                v: alignment.v,
                wrap_text: alignment.wrap_text,
                shrink_to_fit: alignment.shrink_to_fit,
                ..Alignment::default()
            }),
            ..Self::default()
        }
    }
}
struct_codec!(Xf {
    font,
    fill,
    border,
    num_fmt_id,
    alignment,
    protection,
    xf_id,
    quote_prefix,
    pivot_button
});
struct_codec!(AnchorCell {
    col,
    col_off,
    row,
    row_off
});
struct_codec!(AnchorExtent { cx, cy });
struct_codec!(AnchorPos { x, y });
struct_codec!(ChartRef { kind, formula });
struct_codec!(SheetChart {
    part,
    drawing,
    anchor_index,
    anchor,
    refs
}; raw_xml = None);

/// A chart with the edited part XML it saves, laid out after the released
/// chart fields.
pub(crate) struct EditedChart {
    chart: SheetChart,
    raw_xml: Option<String>,
}
struct_codec!(EditedChart { chart, raw_xml });

impl From<&SheetChart> for EditedChart {
    fn from(chart: &SheetChart) -> Self {
        Self {
            raw_xml: chart.raw_xml.clone(),
            chart: SheetChart {
                raw_xml: None,
                ..chart.clone()
            },
        }
    }
}

pub(crate) fn edited_charts(charts: Vec<EditedChart>) -> SnapshotResult<Vec<SheetChart>> {
    charts
        .into_iter()
        .map(|EditedChart { chart, raw_xml }| {
            if raw_xml
                .as_ref()
                .is_some_and(|xml| xml.len() > crate::xlsx_parse::MAX_TREE_BYTES)
            {
                return Err(SnapshotError::new(
                    "snapshot chart XML exceeds its size limit",
                ));
            }
            Ok(SheetChart { raw_xml, ..chart })
        })
        .collect()
}

impl Codec for Color {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        let tag = r.tag()?;
        let mut child = DecodePreflight::new(r.payload, r.position, r.state);
        match tag {
            0 => child.value::<String>()?,
            1 => child.value::<(u8, f64)>()?,
            2 => child.value::<u8>()?,
            3 => {
                r.cost = r.cost.saturating_add(1);
                return Ok(());
            }
            _ => return Err(SnapshotError::new("invalid snapshot color")),
        }
        r.cost = r.cost.max(1usize.saturating_add(child.cost));
        r.position = child.position;
        r.complete = child.complete;
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(
            1usize.saturating_add(
                String::decode_cost()
                    .max(<(u8, f64)>::decode_cost())
                    .max(u8::decode_cost()),
            ),
        )
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Self::Rgb(value) => {
                w.u8(0);
                value.write(w);
            }
            Self::Theme { idx, tint } => {
                w.u8(1);
                idx.write(w);
                tint.write(w);
            }
            Self::Indexed(value) => {
                w.u8(2);
                value.write(w);
            }
            Self::Auto => w.u8(3),
        }
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        Ok(match r.u8()? {
            0 => Self::Rgb(Codec::read(r)?),
            1 => Self::Theme {
                idx: Codec::read(r)?,
                tint: Codec::read(r)?,
            },
            2 => Self::Indexed(Codec::read(r)?),
            3 => Self::Auto,
            _ => return Err(SnapshotError::new("invalid snapshot color")),
        })
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        Ok(match r.atomic::<u8>()? {
            0 => Self::Rgb(r.value()?),
            1 => {
                let (idx, tint) = r.value()?;
                Self::Theme { idx, tint }
            }
            2 => Self::Indexed(r.value()?),
            3 => Self::Auto,
            _ => return Err(SnapshotError::new("invalid snapshot color")),
        })
    }
}

impl Codec for Fill {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        match r.tag()? {
            0 => r.cost = r.cost.saturating_add(1),
            1 => {
                let mut child = DecodePreflight::new(r.payload, r.position, r.state);
                child.value::<Color>()?;
                r.cost = r.cost.max(1usize.saturating_add(child.cost));
                r.position = child.position;
                r.complete = child.complete;
            }
            2 => {
                let mut child = DecodePreflight::new(r.payload, r.position, r.state);
                child.value::<(PatternType, (Option<Color>, Option<Color>))>()?;
                r.cost = r.cost.max(1usize.saturating_add(child.cost));
                r.position = child.position;
                r.complete = child.complete;
            }
            _ => return Err(SnapshotError::new("invalid snapshot fill")),
        }
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(1usize.saturating_add(Color::decode_cost().max(<(
            PatternType,
            (Option<Color>, Option<Color>),
        )>::decode_cost(
        ))))
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Self::None => w.u8(0),
            Self::Solid(color) => {
                w.u8(1);
                color.write(w);
            }
            Self::Pattern { pattern, fg, bg } => {
                w.u8(2);
                pattern.write(w);
                fg.write(w);
                bg.write(w);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        match r.u8()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Solid(Codec::read(r)?)),
            2 => Ok(Self::Pattern {
                pattern: Codec::read(r)?,
                fg: Codec::read(r)?,
                bg: Codec::read(r)?,
            }),
            _ => Err(SnapshotError::new("invalid snapshot fill")),
        }
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        match r.atomic::<u8>()? {
            0 => Ok(Self::None),
            1 => r.value().map(Self::Solid),
            2 => {
                let (pattern, (fg, bg)) = r.value()?;
                Ok(Self::Pattern { pattern, fg, bg })
            }
            _ => Err(SnapshotError::new("invalid snapshot fill")),
        }
    }
}

/// A record in the layout written before patterned fills and the extended border
/// styles: it accepts exactly what those releases wrote.
pub(crate) struct Released<T>(pub(crate) T);

pub(crate) trait ReleasedLayout: Codec {
    const REFUSAL: &'static str;

    fn released_layout(&self) -> bool;
}

impl ReleasedLayout for Fill {
    const REFUSAL: &'static str = "invalid snapshot fill";

    fn released_layout(&self) -> bool {
        !matches!(self, Self::Pattern { .. })
    }
}

impl ReleasedLayout for Border {
    const REFUSAL: &'static str = "invalid snapshot BorderStyle";

    fn released_layout(&self) -> bool {
        [&self.left, &self.right, &self.top, &self.bottom]
            .into_iter()
            .flatten()
            .all(|edge| {
                matches!(
                    edge.style,
                    BorderStyle::Thin
                        | BorderStyle::Medium
                        | BorderStyle::Thick
                        | BorderStyle::Dashed
                        | BorderStyle::Dotted
                        | BorderStyle::Double
                        | BorderStyle::Hair
                )
            })
    }
}

pub(crate) fn released<T: ReleasedLayout>(value: T) -> SnapshotResult<T> {
    if value.released_layout() {
        Ok(value)
    } else {
        Err(SnapshotError::new(T::REFUSAL))
    }
}

impl<T: ReleasedLayout> Codec for Released<T> {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        r.value::<T>()
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(T::decode_cost())
    }

    fn write(&self, w: &mut Writer) {
        self.0.write(w);
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        released(T::read(r)?).map(Self)
    }

    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        released(r.value::<T>()?).map(Self)
    }
}

impl Codec for Theme {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        for _ in 0..12 {
            r.value::<String>()?;
        }
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(String::decode_cost())
    }

    fn write(&self, w: &mut Writer) {
        let Self { colors } = self;
        for color in colors {
            color.write(w);
        }
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        let mut colors = std::array::from_fn(|_| String::new());
        for color in &mut colors {
            *color = Codec::read(r)?;
        }
        Ok(Self { colors })
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        let start = r.position;
        for _ in 0..12 {
            r.prepare::<String>()?;
        }
        r.position = start;
        let mut colors = std::array::from_fn(|_| String::new());
        for color in &mut colors {
            *color = r.take()?;
        }
        Ok(Self { colors })
    }
}

impl Codec for ChartAnchor {
    fn preflight(r: &mut DecodePreflight<'_>) -> SnapshotResult<()> {
        let tag = r.tag()?;
        let mut child = DecodePreflight::new(r.payload, r.position, r.state);
        match tag {
            0 => {
                child.value::<AnchorCell>()?;
                child.value::<AnchorCell>()?;
                child.value::<AnchorEditAs>()?;
            }
            1 => child.value::<(AnchorCell, AnchorExtent)>()?,
            2 => child.value::<(AnchorPos, AnchorExtent)>()?,
            _ => return Err(SnapshotError::new("invalid snapshot chart anchor")),
        }
        r.cost = r.cost.max(1usize.saturating_add(child.cost));
        r.position = child.position;
        r.complete = child.complete;
        Ok(())
    }

    fn decode_cost() -> usize {
        preparation_cost::<Self>().max(
            1usize.saturating_add(
                AnchorCell::decode_cost()
                    .max(AnchorEditAs::decode_cost())
                    .max(<(AnchorCell, AnchorExtent)>::decode_cost())
                    .max(<(AnchorPos, AnchorExtent)>::decode_cost()),
            ),
        )
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Self::TwoCell { from, to, edit_as } => {
                w.u8(0);
                from.write(w);
                to.write(w);
                edit_as.write(w);
            }
            Self::OneCell { from, extent } => {
                w.u8(1);
                from.write(w);
                extent.write(w);
            }
            Self::Absolute { pos, extent } => {
                w.u8(2);
                pos.write(w);
                extent.write(w);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> SnapshotResult<Self> {
        Ok(match r.u8()? {
            0 => Self::TwoCell {
                from: Codec::read(r)?,
                to: Codec::read(r)?,
                edit_as: Codec::read(r)?,
            },
            1 => Self::OneCell {
                from: Codec::read(r)?,
                extent: Codec::read(r)?,
            },
            2 => Self::Absolute {
                pos: Codec::read(r)?,
                extent: Codec::read(r)?,
            },
            _ => return Err(SnapshotError::new("invalid snapshot chart anchor")),
        })
    }
    fn read_bounded(r: &mut BoundedReader<'_>) -> SnapshotResult<Self> {
        Ok(match r.atomic::<u8>()? {
            0 => {
                let start = r.position;
                r.prepare::<AnchorCell>()?;
                r.prepare::<AnchorCell>()?;
                r.prepare::<AnchorEditAs>()?;
                r.position = start;
                Self::TwoCell {
                    from: r.take()?,
                    to: r.take()?,
                    edit_as: r.take()?,
                }
            }
            1 => {
                let (from, extent) = r.value()?;
                Self::OneCell { from, extent }
            }
            2 => {
                let (pos, extent) = r.value()?;
                Self::Absolute { pos, extent }
            }
            _ => return Err(SnapshotError::new("invalid snapshot chart anchor")),
        })
    }
}

const BASE_SECTIONS: usize = 19;
const AUTO_FILTER_SECTION: usize = 19;
const AUTO_FILTER_MANIFEST_TAG: u8 = 24;
const AUTO_FILTER_TAG: usize = 25;
const CONDITIONAL_FORMATS_SECTION: usize = 18;
const CONDITIONAL_FORMATS_MANIFEST_TAG: u8 = 22;
/// Tags a `CONDITIONAL_FORMATS_SECTION` record laid out with italic; a record
/// tagged `RELEASED_CONDITIONAL_FORMATS_TAG` predates it.
const CONDITIONAL_FORMATS_TAG: usize = 26;
const RELEASED_CONDITIONAL_FORMATS_TAG: usize = 23;
/// The sections a manifest tagged with section 0 counts: those before row
/// defaults.
const RELEASED_BASE_SECTIONS: usize = 16;
const ROW_STYLE_SECTION: usize = 17;
/// Tags the manifest of a base with row defaults, which also counts their
/// section.
const ROW_STYLE_MANIFEST_TAG: u8 = 20;
const ROW_STYLE_TAG: u8 = 21;

const XF_SECTION: usize = 13;
/// Tags an `XF_SECTION` record laid out with format facets; a record tagged
/// with the section itself predates them.
const XF_V2_TAG: usize = 17;
/// Tags a chart section record whose charts carry edited part XML; a record
/// tagged with the section itself predates it.
const CHART_XML_TAG: usize = 27;
/// Tags a format section record that carries column defaults; a record
/// tagged with the section itself predates them.
const SIZED_FORMAT_TAG: usize = 28;
/// Tags a format section record, laid out as one tagged `SIZED_FORMAT_TAG`,
/// whose sheet hides its gridlines.
const GRIDLESS_FORMAT_TAG: usize = 29;
const FILL_RECORD: usize = 18;
const BORDER_RECORD: usize = 19;
/// Tags a table section record that carries the table's style; a record
/// tagged with the section itself predates it.
const STYLED_TABLE_TAG: usize = 30;

fn base_section(tag: usize) -> usize {
    match tag {
        20 | 22 | 24 => 0,
        AUTO_FILTER_TAG => AUTO_FILTER_SECTION,
        CONDITIONAL_FORMATS_TAG | RELEASED_CONDITIONAL_FORMATS_TAG => CONDITIONAL_FORMATS_SECTION,
        21 => ROW_STYLE_SECTION,
        XF_V2_TAG => XF_SECTION,
        CHART_XML_TAG => 7,
        STYLED_TABLE_TAG => 16,
        SIZED_FORMAT_TAG | GRIDLESS_FORMAT_TAG => 4,
        FILL_RECORD => 11,
        BORDER_RECORD => 12,
        tag if tag <= RELEASED_BASE_SECTIONS => tag,
        _ => BASE_SECTIONS + 1,
    }
}

fn manifest_tag(base: &WorkbookBase) -> u8 {
    if base.auto_filters.iter().any(Option::is_some) {
        return AUTO_FILTER_MANIFEST_TAG;
    }
    if !base.styles.dxfs.is_empty()
        || base
            .conditional_formats
            .iter()
            .any(|formats| !formats.is_empty())
    {
        CONDITIONAL_FORMATS_MANIFEST_TAG
    } else if base.row_styles.is_empty() {
        0
    } else {
        ROW_STYLE_MANIFEST_TAG
    }
}

fn manifest_counts(tag: usize) -> usize {
    if tag == usize::from(AUTO_FILTER_MANIFEST_TAG) {
        BASE_SECTIONS
    } else if tag == usize::from(CONDITIONAL_FORMATS_MANIFEST_TAG) {
        CONDITIONAL_FORMATS_SECTION
    } else if tag == usize::from(ROW_STYLE_MANIFEST_TAG) {
        ROW_STYLE_SECTION
    } else {
        RELEASED_BASE_SECTIONS
    }
}

fn base_counts(base: &WorkbookBase) -> [usize; BASE_SECTIONS] {
    let WorkbookBase {
        bootstrap_client_id: _,
        date_system: _,
        full_precision: _,
        iterate: _,
        defined_names,
        fingerprint: _,
        fingerprints,
        freeze_panes,
        formats,
        col_styles,
        row_styles,
        hyperlinks,
        conditional_formats: _,
        auto_filters: _,
        charts,
        hidden_dimensions,
        shared_strings,
        styles,
        tables,
    } = base;
    [
        defined_names.len(),
        fingerprints.len(),
        freeze_panes.len(),
        formats.len(),
        col_styles.len(),
        hyperlinks.len(),
        charts.len(),
        hidden_dimensions.len(),
        shared_strings.len(),
        styles.fonts.len(),
        styles.fills.len(),
        styles.borders.len(),
        styles.cell_xfs.len(),
        styles.num_fmts.len(),
        styles.indexed_colors.len(),
        tables.len(),
        row_styles.len(),
        usize::from(
            !base.styles.dxfs.is_empty()
                || base
                    .conditional_formats
                    .iter()
                    .any(|formats| !formats.is_empty()),
        ),
        usize::from(base.auto_filters.iter().any(Option::is_some)),
    ]
}

fn write_manifest(base: &WorkbookBase, w: &mut Writer) {
    let WorkbookBase {
        bootstrap_client_id,
        date_system,
        full_precision,
        iterate,
        defined_names: _,
        fingerprint,
        fingerprints: _,
        freeze_panes: _,
        formats: _,
        col_styles: _,
        row_styles: _,
        hyperlinks: _,
        conditional_formats: _,
        auto_filters: _,
        charts: _,
        hidden_dimensions: _,
        shared_strings: _,
        styles,
        tables: _,
    } = base;
    bootstrap_client_id.write(w);
    CalculationSettings(*date_system, *full_precision, *iterate).write(w);
    fingerprint.write(w);
    styles.theme.write(w);
    for count in &base_counts(base)[..manifest_counts(usize::from(manifest_tag(base)))] {
        count.write(w);
    }
}

#[derive(Clone, Default)]
struct BaseCursor {
    counts: Option<[usize; BASE_SECTIONS]>,
    section: usize,
    index: usize,
    fingerprint_key: Option<i64>,
}

impl BaseCursor {
    fn normalize(&mut self, counts: &[usize; BASE_SECTIONS]) {
        while self.section > 0
            && self.section <= BASE_SECTIONS
            && self.index == counts[self.section - 1]
        {
            self.section += 1;
            self.index = 0;
        }
    }

    fn next(&mut self, base: &WorkbookBase) -> Option<Vec<u8>> {
        let counts = *self.counts.get_or_insert_with(|| base_counts(base));
        self.normalize(&counts);
        if self.section > BASE_SECTIONS {
            return None;
        }
        let WorkbookBase {
            bootstrap_client_id: _,
            date_system: _,
            full_precision: _,
            iterate: _,
            defined_names,
            fingerprint: _,
            fingerprints,
            freeze_panes,
            formats,
            col_styles,
            row_styles,
            hyperlinks,
            conditional_formats,
            auto_filters,
            charts,
            hidden_dimensions,
            shared_strings,
            styles,
            tables,
        } = base;
        let released = self.section == XF_SECTION && styles.is_released_xf(self.index);
        let italic = self.section == CONDITIONAL_FORMATS_SECTION
            && sets_italic(&styles.dxfs, conditional_formats.iter().flatten());
        let edited = self.section == 7
            && charts[self.index]
                .iter()
                .any(|chart| chart.raw_xml.is_some());
        let styled = self.section == 16 && !tables[self.index].style.is_empty();
        let gridless = self.section == 4 && formats[self.index].hide_gridlines;
        let sized = self.section == 4
            && (formats[self.index].default_col_width.is_some()
                || formats[self.index].base_col_width.is_some());
        let mut w = Writer::new();
        w.u8(match self.section {
            0 => usize::from(manifest_tag(base)),
            ROW_STYLE_SECTION => usize::from(ROW_STYLE_TAG),
            CONDITIONAL_FORMATS_SECTION if italic => CONDITIONAL_FORMATS_TAG,
            CONDITIONAL_FORMATS_SECTION => RELEASED_CONDITIONAL_FORMATS_TAG,
            AUTO_FILTER_SECTION => AUTO_FILTER_TAG,
            11 => FILL_RECORD,
            12 => BORDER_RECORD,
            XF_SECTION if !released => XF_V2_TAG,
            7 if edited => CHART_XML_TAG,
            16 if styled => STYLED_TABLE_TAG,
            4 if gridless => GRIDLESS_FORMAT_TAG,
            4 if sized => SIZED_FORMAT_TAG,
            section => section,
        } as u8);
        let index = self.index;
        match self.section {
            0 => write_manifest(base, &mut w),
            1 => defined_names[index].write(&mut w),
            2 => {
                let (key, values) = match self.fingerprint_key {
                    Some(key) => fingerprints
                        .range((std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded))
                        .next(),
                    None => fingerprints.first_key_value(),
                }
                .expect("fingerprint count matches cursor");
                key.write(&mut w);
                values.write(&mut w);
                self.fingerprint_key = Some(*key);
            }
            3 => freeze_panes[index].write(&mut w),
            4 if gridless || sized => formats[index].write(&mut w),
            4 => LegacyFormat::from(&formats[index]).write(&mut w),
            5 => col_styles[index].write(&mut w),
            6 => hyperlinks[index].write(&mut w),
            7 if edited => charts[index]
                .iter()
                .map(EditedChart::from)
                .collect::<Vec<_>>()
                .write(&mut w),
            7 => charts[index].write(&mut w),
            8 => hidden_dimensions[index].write(&mut w),
            9 => shared_strings[index].write(&mut w),
            10 => styles.fonts[index].write(&mut w),
            11 => styles.fills[index].write(&mut w),
            12 => styles.borders[index].write(&mut w),
            13 if released => LegacyXf::from(&styles.cell_xfs[index]).write(&mut w),
            13 => styles.cell_xfs[index].write(&mut w),
            14 => styles.num_fmts[index].write(&mut w),
            15 => styles.indexed_colors[index].write(&mut w),
            16 => {
                tables[index].write(&mut w);
                if styled {
                    tables[index].style.write(&mut w);
                }
            }
            17 => row_styles[index].write(&mut w),
            AUTO_FILTER_SECTION => auto_filters.write(&mut w),
            CONDITIONAL_FORMATS_SECTION if italic => {
                styles.dxfs.write(&mut w);
                conditional_formats.write(&mut w);
            }
            CONDITIONAL_FORMATS_SECTION => write_released_conditional_formats(
                &mut w,
                &styles.dxfs,
                conditional_formats.iter().map(Vec::as_slice),
            ),
            _ => unreachable!(),
        }
        if self.section == 0 {
            self.section = 1;
        } else {
            self.index += 1;
        }
        Some(w.into_bytes())
    }
}

struct BaseEncoder {
    base: Arc<WorkbookBase>,
    cursor: BaseCursor,
    pending: Option<Vec<u8>>,
    offset: usize,
}

impl BaseEncoder {
    fn new(base: Arc<WorkbookBase>) -> Self {
        Self {
            base,
            cursor: BaseCursor::default(),
            pending: None,
            offset: 0,
        }
    }

    fn next(&mut self, budget: SnapshotBudget) -> Option<Vec<u8>> {
        let mut w = Writer::new();
        let mut records = 0;
        while records < budget.max_records() && w.len() < budget.max_bytes() {
            if self.pending.is_none() {
                let Some(record) = self.cursor.next(&self.base) else {
                    break;
                };
                let mut framed_record = Writer::new();
                framed_record.bytes(&record);
                self.pending = Some(framed_record.into_bytes());
            }
            let record = self.pending.as_ref().expect("encoded base record");
            let count = (record.len() - self.offset).min(budget.max_bytes() - w.len());
            w.raw(&record[self.offset..self.offset + count]);
            self.offset += count;
            if self.offset == record.len() {
                self.pending = None;
                self.offset = 0;
                records += 1;
            }
        }
        (!w.is_empty()).then(|| w.into_bytes())
    }
}

#[derive(Default)]
struct BaseStreamDecoder {
    length: Option<usize>,
    varint: u64,
    shift: u32,
    record: Vec<u8>,
}

impl BaseStreamDecoder {
    fn push(
        &mut self,
        mut payload: &[u8],
        records: &mut LinkedList<Vec<u8>>,
    ) -> SnapshotResult<()> {
        while !payload.is_empty() {
            if let Some(length) = self.length {
                let count = (length - self.record.len()).min(payload.len());
                self.record.extend_from_slice(&payload[..count]);
                payload = &payload[count..];
                if self.record.len() == length {
                    records.push_back(std::mem::take(&mut self.record));
                    self.length = None;
                }
            } else {
                let byte = payload[0];
                payload = &payload[1..];
                let bits = u64::from(byte & 0x7f);
                if self.shift == 63 && bits > 1 {
                    return Err(SnapshotError::new("authority base length overflows u64"));
                }
                self.varint |= bits << self.shift;
                if byte & 0x80 == 0 {
                    let length = usize::try_from(self.varint)
                        .map_err(|_| SnapshotError::new("authority base length overflows usize"))?;
                    if length == 0 {
                        return Err(SnapshotError::new("authority base record is empty"));
                    }
                    if length > crate::xlsx_parse::SNAPSHOT_RECORD_MAX_BYTES {
                        return Err(SnapshotError::new(
                            "authority base record exceeds byte limit",
                        ));
                    }
                    self.record
                        .try_reserve_exact(length)
                        .map_err(|_| SnapshotError::new("cannot allocate authority base record"))?;
                    self.length = Some(length);
                    self.varint = 0;
                    self.shift = 0;
                } else {
                    self.shift += 7;
                    if self.shift > 63 {
                        return Err(SnapshotError::new("authority base length overflows u64"));
                    }
                }
            }
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.length.is_none() && self.shift == 0 && self.record.is_empty()
    }
}

pub(crate) struct AuthoritySnapshotEncoder {
    base: BaseEncoder,
    yrs: std::vec::IntoIter<Vec<u8>>,
    base_ordinal: u64,
    yrs_ordinal: u64,
    yrs_count: u64,
    split_fallback: Option<String>,
}

impl AuthoritySnapshotEncoder {
    pub(crate) fn new(a: &WorkbookAuthority, budget: SnapshotBudget) -> SnapshotResult<Self> {
        let WorkbookAuthority {
            doc,
            projection_valid: _,
            plain_style_cells: _,
            snapshot_revision: _,
            base,
            history: _,
            next_sheet_id: _,
            undo_stack: _,
            redo_stack: _,
            collaborative: _,
        } = a;
        let mut preflight = BaseCursor::default();
        while let Some(record) = preflight.next(base) {
            if record.len() > crate::xlsx_parse::SNAPSHOT_RECORD_MAX_BYTES {
                return Err(SnapshotError::new(
                    "authority base record exceeds byte limit",
                ));
            }
        }
        let update = doc
            .transact()
            .encode_state_as_update_v1(&StateVector::default());
        let (parts, split_fallback) =
            match split_update_v1_bounded(&update, budget.max_records(), budget.max_bytes()) {
                Ok(parts) => (parts, None),
                Err(reason) => (
                    split_fallback_v1_bounded(&update, budget.max_records(), budget.max_bytes())
                        .map_err(|failure| {
                            SnapshotError::new(format!(
                                "invalid Yrs snapshot: {}",
                                failure.reason(),
                            ))
                        })?,
                    Some(reason.reason().to_owned()),
                ),
            };
        let yrs_count = parts.len() as u64;
        Ok(Self {
            base: BaseEncoder::new(Arc::clone(base)),
            yrs: parts.into_iter(),
            base_ordinal: 0,
            yrs_ordinal: 0,
            yrs_count,
            split_fallback,
        })
    }

    pub(crate) fn next(&mut self, budget: SnapshotBudget) -> SnapshotResult<Option<Vec<u8>>> {
        if let Some(payload) = self.base.next(budget) {
            let chunk = frame(ChunkKind::AuthorityBase, self.base_ordinal, &payload);
            self.base_ordinal += 1;
            return Ok(Some(chunk));
        }
        if let Some(payload) = self.yrs.next() {
            let chunk = frame(ChunkKind::Yrs, self.yrs_ordinal, &payload);
            self.yrs_ordinal += 1;
            return Ok(Some(chunk));
        }
        Ok(None)
    }

    pub(crate) fn split_fallback(&self) -> Option<String> {
        self.split_fallback.clone()
    }

    pub(crate) fn chunk_counts(&self, budget: SnapshotBudget) -> (u64, u64) {
        let mut base = BaseEncoder::new(Arc::clone(&self.base.base));
        let mut count = 0;
        while base.next(budget).is_some() {
            count += 1;
        }
        (count, self.yrs_count)
    }
}

impl WorkbookAuthority {
    pub(crate) fn snapshot_identity(&self) -> (u64, String, u64) {
        let Self {
            doc,
            projection_valid: _,
            plain_style_cells: _,
            snapshot_revision: _,
            base: _,
            history: _,
            next_sheet_id,
            undo_stack: _,
            redo_stack: _,
            collaborative: _,
        } = self;
        (
            doc.client_id().get(),
            doc.guid().to_string(),
            *next_sheet_id,
        )
    }
}

struct BaseManifest {
    client: u64,
    date: CalculationSettings,
    fingerprint: String,
    theme: Theme,
    counts: [usize; BASE_SECTIONS],
}

enum BaseRecord {
    Manifest(Box<BaseManifest>),
    DefinedName(DefinedName),
    Fingerprints((i64, Vec<String>)),
    FreezePane(Option<FreezePane>),
    Format(SheetFormat),
    Columns(Vec<ColStyle>),
    Rows(BTreeMap<u32, u32>),
    Hyperlinks(Vec<Hyperlink>),
    Charts(Vec<SheetChart>),
    Hidden(HiddenDimensions),
    String(String),
    Font(Font),
    Fill(Fill),
    Border(Border),
    Xf(Xf),
    ReleasedXf(Xf),
    NumberFormat((u16, String)),
    Color(String),
    Table(Table),
    ConditionalFormats(ConditionalFormatSnapshot),
    AutoFilters(Vec<Option<AutoFilter>>),
}

impl BaseRecord {
    fn preflight_cost(tag: usize, r: &mut DecodePreflight<'_>) -> SnapshotResult<usize> {
        match tag {
            0 | 20 | 22 | 24 => {
                r.value::<u64>()?;
                r.value::<CalculationSettings>()?;
                r.value::<String>()?;
                r.value::<Theme>()?;
                for _ in 0..manifest_counts(tag) {
                    r.value::<usize>()?;
                }
                r.cost = r.cost.max(std::mem::size_of::<BaseManifest>());
            }
            1 => r.value::<DefinedName>()?,
            2 => r.value::<(i64, Vec<String>)>()?,
            3 => r.value::<Option<FreezePane>>()?,
            4 => r.value::<LegacyFormat>()?,
            SIZED_FORMAT_TAG | GRIDLESS_FORMAT_TAG => r.value::<SheetFormat>()?,
            5 => r.value::<Vec<ColStyle>>()?,
            6 => r.value::<Vec<Hyperlink>>()?,
            7 => r.value::<Vec<SheetChart>>()?,
            CHART_XML_TAG => r.value::<Vec<EditedChart>>()?,
            8 => r.value::<HiddenDimensions>()?,
            9 | 15 => r.value::<String>()?,
            10 => r.value::<Font>()?,
            11 => r.value::<Released<Fill>>()?,
            12 => r.value::<Released<Border>>()?,
            XF_SECTION => r.value::<LegacyXf>()?,
            XF_V2_TAG => r.value::<Xf>()?,
            14 => r.value::<(u16, String)>()?,
            16 => r.value::<Table>()?,
            STYLED_TABLE_TAG => r.value::<StyledTable>()?,
            21 => r.value::<BTreeMap<u32, u32>>()?,
            FILL_RECORD => r.value::<Fill>()?,
            BORDER_RECORD => r.value::<Border>()?,
            CONDITIONAL_FORMATS_TAG => r.value::<ConditionalFormatSnapshot>()?,
            RELEASED_CONDITIONAL_FORMATS_TAG => r.value::<LegacyConditionalFormatSnapshot>()?,
            AUTO_FILTER_TAG => r.value::<Vec<Option<AutoFilter>>>()?,
            _ => return Err(SnapshotError::new("invalid authority base section")),
        }
        Ok(r.cost)
    }

    fn read(r: &mut BoundedReader<'_>, tag: usize) -> SnapshotResult<Self> {
        Ok(match tag {
            0 | 20 | 22 | 24 => {
                let start = r.position;
                r.prepare::<u64>()?;
                r.prepare::<CalculationSettings>()?;
                r.prepare::<String>()?;
                r.prepare::<Theme>()?;
                for _ in 0..manifest_counts(tag) {
                    r.prepare::<usize>()?;
                }
                let cost = std::mem::size_of::<BaseManifest>();
                if cost > r.remaining {
                    return BoundedReader::pending();
                }
                r.remaining -= cost;
                #[cfg(any())]
                crate::xlsx::snapshot::step::allocate(cost);
                r.position = start;
                let client = r.take()?;
                let date = r.take()?;
                let fingerprint = r.take()?;
                let theme = r.take()?;
                let mut counts = [0; BASE_SECTIONS];
                for count in counts.iter_mut().take(manifest_counts(tag)) {
                    *count = r.take()?;
                }
                Self::Manifest(Box::new(BaseManifest {
                    client,
                    date,
                    fingerprint,
                    theme,
                    counts,
                }))
            }
            1 => Self::DefinedName(r.value()?),
            2 => Self::Fingerprints(r.value()?),
            3 => Self::FreezePane(r.value()?),
            4 => Self::Format(r.value::<LegacyFormat>()?.into()),
            SIZED_FORMAT_TAG => Self::Format(r.value()?),
            GRIDLESS_FORMAT_TAG => Self::Format(SheetFormat {
                hide_gridlines: true,
                ..r.value()?
            }),
            5 => Self::Columns(r.value()?),
            6 => Self::Hyperlinks(r.value()?),
            7 => Self::Charts(r.value()?),
            CHART_XML_TAG => Self::Charts(edited_charts(r.value()?)?),
            8 => Self::Hidden(r.value()?),
            9 => Self::String(r.value()?),
            10 => Self::Font(r.value()?),
            11 => Self::Fill(r.value::<Released<Fill>>()?.0),
            12 => Self::Border(r.value::<Released<Border>>()?.0),
            XF_SECTION => Self::ReleasedXf(r.value::<LegacyXf>()?.into()),
            XF_V2_TAG => Self::Xf(r.value()?),
            14 => Self::NumberFormat(r.value()?),
            15 => Self::Color(r.value()?),
            16 => Self::Table(r.value()?),
            STYLED_TABLE_TAG => Self::Table(styled_table(r.value()?)),
            21 => Self::Rows(r.value()?),
            FILL_RECORD => Self::Fill(r.value()?),
            BORDER_RECORD => Self::Border(r.value()?),
            CONDITIONAL_FORMATS_TAG => Self::ConditionalFormats(r.value()?),
            RELEASED_CONDITIONAL_FORMATS_TAG => Self::ConditionalFormats(
                released_conditional_formats(r.value::<LegacyConditionalFormatSnapshot>()?),
            ),
            AUTO_FILTER_TAG => Self::AutoFilters(r.value()?),
            _ => return Err(SnapshotError::new("invalid authority base section")),
        })
    }
}

#[derive(Default)]
struct BaseBuilder {
    base: Option<WorkbookBase>,
    counts: [usize; BASE_SECTIONS],
    cursor: BaseCursor,
    growth: Growth<WorkbookBase>,
    decode: BaseDecode,
    ordinal: u64,
}

impl BaseBuilder {
    fn preflight(&self, payload: &[u8], budget: SnapshotBudget) -> SnapshotResult<BaseCursor> {
        self.decode.is_pending_for((self.ordinal, 0))?;
        if budget.max_bytes() < DECODE_RESERVATION {
            return Err(SnapshotError::new(
                "authority base decoding byte budget is too small",
            ));
        }
        let mut cursor = self.cursor.clone();
        cursor.normalize(&self.counts);
        let tag = usize::from(Reader::new(payload).u8()?);
        let section = base_section(tag);
        if section != cursor.section || section > BASE_SECTIONS {
            return Err(SnapshotError::new("unexpected authority base record"));
        }
        let cost = DECODE_RESERVATION
            .saturating_add(1)
            .saturating_add(BaseRecord::preflight_cost(
                tag,
                &mut DecodePreflight::new(payload, 1, &self.decode),
            )?);
        if cost > budget.max_bytes() {
            return Err(SnapshotError::new(
                "snapshot authority exceeds advance byte budget",
            ));
        }
        Ok(cursor)
    }

    fn push_bounded(&mut self, payload: &[u8], budget: SnapshotBudget) -> SnapshotResult<bool> {
        self.cursor = self.preflight(payload, budget)?;
        self.decode.bind((self.ordinal, 0))?;
        let mut reader = BoundedReader {
            payload,
            position: 0,
            remaining: budget.max_bytes() - DECODE_RESERVATION,
            elements: 0,
            max_elements: budget.max_records(),
            state: &mut self.decode,
        };
        let tag = usize::from(reader.atomic::<u8>()?);
        let section = base_section(tag);
        if section != self.cursor.section || section > BASE_SECTIONS {
            return Err(SnapshotError::new("unexpected authority base record"));
        }
        let record = BaseRecord::read(&mut reader, tag);
        crate::xlsx::snapshot::step::record(1, budget.max_bytes() - reader.remaining);
        let record = match record {
            Ok(record) => record,
            Err(failure) if failure.to_string() == DECODE_PENDING => return Ok(false),
            Err(failure) => return Err(failure),
        };
        if reader.position != payload.len() {
            return Err(SnapshotError::new(
                "authority base record has trailing bytes",
            ));
        }
        *reader.state = BaseDecode::default();
        match record {
            BaseRecord::Manifest(manifest) => {
                let BaseManifest {
                    client,
                    date: CalculationSettings(date_system, full_precision, iterate),
                    fingerprint,
                    theme,
                    counts,
                } = *manifest;
                self.counts = counts;
                let mut styles = Stylesheet::default();
                styles.theme = theme;
                self.base = Some(WorkbookBase {
                    bootstrap_client_id: client,
                    date_system,
                    full_precision,
                    iterate,
                    defined_names: Vec::new(),
                    fingerprint,
                    fingerprints: BTreeMap::new().into(),
                    freeze_panes: Vec::new(),
                    formats: Vec::new(),
                    col_styles: Vec::new(),
                    row_styles: Vec::new(),
                    hyperlinks: Vec::new(),
                    conditional_formats: Vec::new(),
                    auto_filters: Vec::new(),
                    charts: Vec::new(),
                    hidden_dimensions: Vec::new(),
                    shared_strings: Vec::new(),
                    styles,
                    tables: Vec::new(),
                });
                self.cursor.section = 1;
            }
            record => {
                let base = self
                    .base
                    .as_mut()
                    .ok_or_else(|| SnapshotError::new("authority base manifest is missing"))?;
                match record {
                    BaseRecord::DefinedName(value) => base.defined_names.push(value),
                    BaseRecord::FreezePane(value) => base.freeze_panes.push(value),
                    BaseRecord::Format(value) => base.formats.push(value),
                    BaseRecord::Columns(value) => base.col_styles.push(value),
                    BaseRecord::Rows(value) => base.row_styles.push(value),
                    BaseRecord::Hyperlinks(value) => base.hyperlinks.push(value),
                    BaseRecord::Charts(value) => base.charts.push(value),
                    BaseRecord::Hidden(value) => base.hidden_dimensions.push(value),
                    BaseRecord::String(value) => base.shared_strings.push(value),
                    BaseRecord::Font(value) => base.styles.fonts.push(value),
                    BaseRecord::Fill(value) => base.styles.fills.push(value),
                    BaseRecord::Border(value) => base.styles.borders.push(value),
                    BaseRecord::Xf(value) => base.styles.cell_xfs.push(value),
                    BaseRecord::ReleasedXf(value) => base.styles.push_released_xf(value),
                    BaseRecord::NumberFormat(value) => base.styles.num_fmts.push(value),
                    BaseRecord::Color(value) => base.styles.indexed_colors.push(value),
                    BaseRecord::Table(value) => base.tables.push(value),
                    BaseRecord::AutoFilters(filters) => base.auto_filters = filters,
                    BaseRecord::ConditionalFormats((dxfs, formats)) => {
                        base.styles.dxfs = dxfs;
                        base.conditional_formats = formats;
                    }
                    BaseRecord::Fingerprints((key, value)) => {
                        if self
                            .cursor
                            .fingerprint_key
                            .is_some_and(|previous| previous >= key)
                        {
                            return Err(SnapshotError::new(
                                "snapshot fingerprints are not increasing",
                            ));
                        }
                        base.fingerprints.insert(key, value);
                        self.cursor.fingerprint_key = Some(key);
                    }
                    BaseRecord::Manifest(_) => unreachable!(),
                }
                self.cursor.index += 1;
            }
        }
        self.ordinal += 1;
        Ok(true)
    }

    fn advance_capacity(&mut self, record: &[u8], budget: SnapshotBudget) -> SnapshotResult<bool> {
        self.cursor.normalize(&self.counts);
        let section = base_section(usize::from(Reader::new(record).u8()?));
        if section != self.cursor.section || section > BASE_SECTIONS {
            return Err(SnapshotError::new("unexpected authority base record"));
        }
        if section == 0 {
            return Ok(true);
        }
        let base = self
            .base
            .as_mut()
            .ok_or_else(|| SnapshotError::new("authority base manifest is missing"))?;
        let g = &mut self.growth;
        match section {
            1 => g.ensure(base, |b| Ok(&mut b.defined_names), budget),
            3 => g.ensure(base, |b| Ok(&mut b.freeze_panes), budget),
            4 => g.ensure(base, |b| Ok(&mut b.formats), budget),
            5 => g.ensure(base, |b| Ok(&mut b.col_styles), budget),
            6 => g.ensure(base, |b| Ok(&mut b.hyperlinks), budget),
            7 => g.ensure(base, |b| Ok(&mut b.charts), budget),
            8 => g.ensure(base, |b| Ok(&mut b.hidden_dimensions), budget),
            9 => g.ensure(base, |b| Ok(&mut b.shared_strings), budget),
            10 => g.ensure(base, |b| Ok(&mut b.styles.fonts), budget),
            11 => g.ensure(base, |b| Ok(&mut b.styles.fills), budget),
            12 => g.ensure(base, |b| Ok(&mut b.styles.borders), budget),
            13 => g.ensure(base, |b| Ok(&mut b.styles.cell_xfs), budget),
            14 => g.ensure(base, |b| Ok(&mut b.styles.num_fmts), budget),
            15 => g.ensure(base, |b| Ok(&mut b.styles.indexed_colors), budget),
            16 => g.ensure(base, |b| Ok(&mut b.tables), budget),
            17 => g.ensure(base, |b| Ok(&mut b.row_styles), budget),
            _ => Ok(true),
        }
    }

    fn is_complete(&self) -> bool {
        let mut cursor = self.cursor.clone();
        cursor.normalize(&self.counts);
        self.base.is_some() && cursor.section > BASE_SECTIONS && !self.growth.is_pending()
    }

    fn finish(self) -> SnapshotResult<WorkbookBase> {
        if !self.is_complete() {
            return Err(SnapshotError::new("authority base is incomplete"));
        }
        self.base
            .ok_or_else(|| SnapshotError::new("authority base is missing"))
    }
}

pub(crate) struct AuthorityHydrator {
    doc: Doc,
    base: BaseBuilder,
    base_stream: BaseStreamDecoder,
    pending_base: LinkedList<Vec<u8>>,
    expected_base_chunks: u64,
    expected_yrs_chunks: u64,
    base_chunks: u64,
    yrs_chunks: u64,
    state_vector: Vec<u8>,
    next_sheet_id: u64,
    failed: bool,
    yrs_cursor: Option<UpdateCursor>,
    causal: CausalState,
    final_vector_offset: usize,
    final_vector_clients: usize,
    vector_validated: bool,
}

fn hydrate_snapshot_doc(doc: &Doc, payload: &[u8]) -> Result<(), String> {
    let update = decode_local_update_v1(payload)?;
    let mut transaction = doc.transact_mut_with(HYDRATE_ORIGIN);
    let events = transaction
        .events()
        .is_some()
        .then(|| std::mem::take(transaction.events_mut()));
    let result = transaction
        .apply_update(update)
        .map_err(|failure| failure.to_string());
    transaction.commit();
    if let Some(events) = events {
        *transaction.events_mut() = events;
    }
    result
}

impl AuthorityHydrator {
    pub(crate) fn new(header: &SnapshotHeader) -> SnapshotResult<Self> {
        match header.mode {
            SnapshotMode::Standalone => {}
        }
        if header.client_id > MAX_SAFE_CLIENT_ID {
            return Err(SnapshotError::new("snapshot client id is out of range"));
        }
        decode_state_vector_v1(&header.state_vector).map_err(SnapshotError::new)?;
        let expected_base_chunks = header.chunk_count(ChunkKind::AuthorityBase);
        let expected_yrs_chunks = header.chunk_count(ChunkKind::Yrs);
        if expected_base_chunks == 0 || expected_yrs_chunks == 0 {
            return Err(SnapshotError::new("snapshot authority chunks are missing"));
        }
        let mut vector = Reader::new(&header.state_vector);
        let final_vector_clients = vector.var_usize()?;
        let final_vector_offset = header.state_vector.len() - vector.rest().len();
        Ok(Self {
            doc: Doc::with_options(Options::with_guid_and_client_id(
                header.guid.as_str().into(),
                ClientID::new(header.client_id),
            )),
            base: BaseBuilder::default(),
            base_stream: BaseStreamDecoder::default(),
            pending_base: LinkedList::new(),
            expected_base_chunks,
            expected_yrs_chunks,
            base_chunks: 0,
            yrs_chunks: 0,
            state_vector: header.state_vector.clone(),
            next_sheet_id: header.next_sheet_id,
            failed: false,
            yrs_cursor: None,
            causal: CausalState::default(),
            final_vector_offset,
            final_vector_clients,
            vector_validated: false,
        })
    }

    pub(crate) fn push_base(&mut self, payload: &[u8]) -> SnapshotResult<()> {
        let result = (|| {
            if self.failed || self.base_chunks >= self.expected_base_chunks {
                return Err(SnapshotError::new("unexpected authority base chunk"));
            }
            if payload.is_empty() {
                return Err(SnapshotError::new("authority base chunk is empty"));
            }
            self.base_stream.push(payload, &mut self.pending_base)?;
            self.base_chunks += 1;
            Ok(())
        })();
        self.failed |= result.is_err();
        result
    }

    pub(crate) fn advance_yrs(
        &mut self,
        payload: &[u8],
        budget: SnapshotBudget,
    ) -> SnapshotResult<SnapshotProgress> {
        if self.failed || self.yrs_chunks >= self.expected_yrs_chunks {
            return Err(SnapshotError::new("unexpected Yrs snapshot chunk"));
        }
        let cursor = self.yrs_cursor.get_or_insert_with(UpdateCursor::default);
        if let Some(part) = cursor
            .next_admitted(payload, budget.max_records(), budget.max_bytes())
            .map_err(|failure| match failure {
                SplitError::OversizedStruct => {
                    SnapshotError::new("Yrs snapshot record exceeds advance byte budget")
                }
                SplitError::SharedText => {
                    SnapshotError::new("shared Yrs text is not supported in workbook snapshots")
                }
                _ => SnapshotError::new(format!("invalid Yrs snapshot: {}", failure.reason())),
            })?
        {
            if has_pending(&self.doc) {
                self.failed = true;
                return Err(SnapshotError::new(
                    "authority snapshot has pending Yrs state",
                ));
            }
            if let Err(failure) = self.causal.admit(&part.bytes) {
                self.failed = true;
                return Err(SnapshotError::new(format!(
                    "invalid Yrs snapshot: {}",
                    failure.reason(),
                )));
            }
            hydrate_snapshot_doc(&self.doc, &part.bytes).map_err(SnapshotError::new)?;
            if has_pending(&self.doc) {
                self.failed = true;
                return Err(SnapshotError::new(
                    "authority snapshot has pending Yrs state",
                ));
            }
            crate::xlsx::snapshot::step::record(part.records, part.bytes.len());
            #[cfg(any())]
            {
                if part.bytes[0] == 0 {
                    crate::xlsx::snapshot::step::delete(part.records);
                }
            }
            if !cursor
                .is_complete(payload)
                .map_err(|_| SnapshotError::new("invalid Yrs snapshot tail"))?
            {
                return Ok(SnapshotProgress::pending());
            }
            self.yrs_cursor = None;
            self.yrs_chunks += 1;
            Ok(SnapshotProgress::ready())
        } else {
            self.yrs_cursor = None;
            self.yrs_chunks += 1;
            Ok(SnapshotProgress::ready())
        }
    }

    fn advance_base(&mut self, budget: SnapshotBudget) -> SnapshotResult<SnapshotProgress> {
        if self.failed {
            return Err(SnapshotError::new("authority snapshot hydration failed"));
        }
        if let Some(record) = self.pending_base.front() {
            if let Err(error) = self.base.preflight(record, budget) {
                self.failed = (!budget.is_partial() || !error.is_budget_refusal())
                    && error.to_string() != "snapshot authority exceeds advance byte budget";
                return Err(error);
            }
            if !self.base.advance_capacity(record, budget)? {
                return Ok(SnapshotProgress::pending());
            }
            match self.base.push_bounded(record, budget) {
                Ok(false) => return Ok(SnapshotProgress::pending()),
                Ok(true) => {
                    self.pending_base.pop_front();
                }
                Err(error) => {
                    self.failed = (!budget.is_partial() || !error.is_budget_refusal())
                        && error.to_string() != "snapshot authority exceeds advance byte budget";
                    return Err(error);
                }
            }
        }
        if self.pending_base.is_empty() {
            if self.base_chunks == self.expected_base_chunks && !self.base.is_complete() {
                self.failed = true;
                return Err(SnapshotError::new("authority base is incomplete"));
            }
            Ok(SnapshotProgress::ready())
        } else {
            Ok(SnapshotProgress::pending())
        }
    }

    pub(crate) fn has_pending_base(&self) -> bool {
        !self.pending_base.is_empty()
    }

    pub(crate) fn advance_bounded(
        &mut self,
        budget: SnapshotBudget,
    ) -> SnapshotResult<SnapshotProgress> {
        self.advance_base(budget)
    }

    pub(crate) fn take_validation_keys(&mut self) -> crate::xlsx::snapshot::yrs_split::SnapshotKeys {
        self.causal.take_keys()
    }

    pub(crate) fn finish_drained(self) -> SnapshotResult<WorkbookAuthority> {
        if !self.causal.is_empty() || !self.vector_validated {
            return Err(SnapshotError::new(
                "authority causal metadata is not drained",
            ));
        }
        self.finish_parts()
    }

    fn finish_parts(self) -> SnapshotResult<WorkbookAuthority> {
        if self.failed
            || self.base_chunks != self.expected_base_chunks
            || self.yrs_chunks != self.expected_yrs_chunks
        {
            return Err(SnapshotError::new(
                "authority snapshot chunks are incomplete",
            ));
        }
        if !self.pending_base.is_empty() || self.yrs_cursor.is_some() {
            return Err(SnapshotError::new(
                "authority snapshot has pending base records",
            ));
        }
        if !self.base_stream.is_complete() {
            return Err(SnapshotError::new(
                "authority snapshot base record is truncated",
            ));
        }
        if has_pending(&self.doc) {
            return Err(SnapshotError::new(
                "authority snapshot has pending Yrs state",
            ));
        }
        let base = self.base.finish()?;
        let authority = WorkbookAuthority::hydrated(self.doc, Arc::new(base), self.next_sheet_id);
        if !self.vector_validated
            && !same_state_vector(&authority.encode_state_vector_v1(), &self.state_vector)
        {
            return Err(SnapshotError::new(
                "authority snapshot state vector differs",
            ));
        }
        Ok(authority)
    }

    pub(crate) fn advance_finalization(
        &mut self,
        budget: SnapshotBudget,
    ) -> SnapshotResult<SnapshotProgress> {
        let mut records = 0;
        let mut bytes = 0;
        while records < budget.max_records() && !self.causal.is_empty() {
            let clock = self.causal.final_clock();
            let (_, count, cost) = self.causal.drain(1, budget.max_bytes() - bytes);
            if count == 0 {
                break;
            }
            if let Some((client, clock)) = clock {
                let mut vector = Reader::new(&self.state_vector[self.final_vector_offset..]);
                if self.final_vector_clients == 0
                    || vector.var_u64()? != client
                    || vector.var_u32()? != clock
                {
                    return Err(SnapshotError::new(
                        "authority snapshot state vector differs",
                    ));
                }
                self.final_vector_clients -= 1;
                self.final_vector_offset = self.state_vector.len() - vector.rest().len();
            }
            records += count;
            bytes += cost;
        }
        crate::xlsx::snapshot::step::record(records, bytes);
        #[cfg(any())]
        crate::xlsx::snapshot::step::drain(records);
        if records == 0 && !self.causal.is_empty() {
            return Err(SnapshotError::new(
                "snapshot authority retirement exceeds advance byte budget",
            ));
        }
        if self.causal.is_empty() {
            if self.final_vector_clients != 0 || self.final_vector_offset != self.state_vector.len()
            {
                return Err(SnapshotError::new(
                    "authority snapshot state vector differs",
                ));
            }
            self.vector_validated = true;
        }
        if self.vector_validated && records == 0 {
            Ok(SnapshotProgress::ready())
        } else {
            Ok(SnapshotProgress::pending())
        }
    }
}

fn same_state_vector(left: &[u8], right: &[u8]) -> bool {
    use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
    left == right
        || matches!(
            (exav_render_ooxml::shim::yrs::StateVector::decode_v1(left), exav_render_ooxml::shim::yrs::StateVector::decode_v1(right)),
            (Ok(left), Ok(right)) if left == right
        )
}

impl WorkbookAuthority {
    pub(crate) fn validate_snapshot_model(
        &self,
        model: &mut WorkbookModel,
        validation: &mut super::snapshot_validation::SnapshotValidation,
        keys: &mut crate::xlsx::snapshot::yrs_split::SnapshotKeys,
        budget: SnapshotBudget,
    ) -> SnapshotResult<bool> {
        validation.advance(self, model, keys, budget)
    }
}

