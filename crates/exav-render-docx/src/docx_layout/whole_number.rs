// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Integer request fields whose values the parsed document model holds as
//! `f64`. A host that forwards the parsed model through serde writes those
//! values as `1.0`, so these fields accept a whole-number float as the
//! integer and reject a fractional or out-of-range one, naming the field.

use std::fmt;
use std::marker::PhantomData;

use serde::Deserializer;
use serde::de::{Error, Visitor};

pub(crate) trait WholeNumber: Sized + fmt::Display {
    const KIND: &'static str;
    fn from_i64(value: i64) -> Option<Self>;
    fn from_u64(value: u64) -> Option<Self>;
    fn from_f64(value: f64) -> Option<Self>;
    fn deserialize_typed<'de, D: Deserializer<'de>, V: Visitor<'de, Value = Self>>(
        deserializer: D,
        visitor: V,
    ) -> Result<Self, D::Error>;
}

const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;

impl WholeNumber for i64 {
    const KIND: &'static str = "an integer";
    fn from_i64(value: i64) -> Option<Self> {
        Some(value)
    }
    fn from_u64(value: u64) -> Option<Self> {
        i64::try_from(value).ok()
    }
    fn from_f64(value: f64) -> Option<Self> {
        (value.fract() == 0.0 && (-TWO_POW_63..TWO_POW_63).contains(&value)).then_some(value as i64)
    }
    fn deserialize_typed<'de, D: Deserializer<'de>, V: Visitor<'de, Value = Self>>(
        deserializer: D,
        visitor: V,
    ) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(visitor)
        } else {
            deserializer.deserialize_i64(visitor)
        }
    }
}

impl WholeNumber for u64 {
    const KIND: &'static str = "a nonnegative integer";
    fn from_i64(value: i64) -> Option<Self> {
        u64::try_from(value).ok()
    }
    fn from_u64(value: u64) -> Option<Self> {
        Some(value)
    }
    fn from_f64(value: f64) -> Option<Self> {
        (value.fract() == 0.0 && (0.0..TWO_POW_64).contains(&value)).then_some(value as u64)
    }
    fn deserialize_typed<'de, D: Deserializer<'de>, V: Visitor<'de, Value = Self>>(
        deserializer: D,
        visitor: V,
    ) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(visitor)
        } else {
            deserializer.deserialize_u64(visitor)
        }
    }
}

struct Whole<T> {
    field: &'static str,
    kind: PhantomData<T>,
}

impl<T: WholeNumber> Whole<T> {
    fn reject<E: Error>(&self, value: impl fmt::Display) -> E {
        E::custom(format!("{} must be {}, got {value}", self.field, T::KIND))
    }
}

impl<'de, T: WholeNumber> Visitor<'de> for Whole<T> {
    type Value = T;
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "{} as {}", self.field, T::KIND)
    }
    fn visit_i64<E: Error>(self, value: i64) -> Result<T, E> {
        T::from_i64(value).ok_or_else(|| self.reject(value))
    }
    fn visit_u64<E: Error>(self, value: u64) -> Result<T, E> {
        T::from_u64(value).ok_or_else(|| self.reject(value))
    }
    fn visit_f64<E: Error>(self, value: f64) -> Result<T, E> {
        T::from_f64(value).ok_or_else(|| self.reject(value))
    }
}

struct OptionalWhole<T>(Whole<T>);

impl<'de, T: WholeNumber> Visitor<'de> for OptionalWhole<T> {
    type Value = Option<T>;
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        self.0.expecting(formatter)?;
        formatter.write_str(" or null")
    }
    fn visit_none<E: Error>(self) -> Result<Option<T>, E> {
        Ok(None)
    }
    fn visit_unit<E: Error>(self) -> Result<Option<T>, E> {
        Ok(None)
    }
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<T>, D::Error> {
        T::deserialize_typed(deserializer, self.0).map(Some)
    }
}

pub(crate) fn required<'de, T: WholeNumber, D: Deserializer<'de>>(
    deserializer: D,
    field: &'static str,
) -> Result<T, D::Error> {
    T::deserialize_typed(
        deserializer,
        Whole {
            field,
            kind: PhantomData,
        },
    )
}

pub(crate) fn optional<'de, T: WholeNumber, D: Deserializer<'de>>(
    deserializer: D,
    field: &'static str,
) -> Result<Option<T>, D::Error> {
    deserializer.deserialize_option(OptionalWhole(Whole {
        field,
        kind: PhantomData,
    }))
}

macro_rules! whole_fields {
    ($($name:ident: $kind:ident $ty:ty = $field:literal;)*) => {
        $(
            pub(crate) fn $name<'de, D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<whole_fields!(@ty $kind $ty), D::Error> {
                $crate::docx_layout::whole_number::$kind(deserializer, $field)
            }
        )*
    };
    (@ty required $ty:ty) => { $ty };
    (@ty optional $ty:ty) => { Option<$ty> };
}

whole_fields! {
    note_id: required i64 = "note id";
    note_num_start: optional i64 = "numStart";
    footnote_columns: optional u64 = "footnoteColumns";
    page_start: optional u64 = "page numbering start";
    relative_height: optional u64 = "relativeHeight";
    grid_before: optional u64 = "gridBefore";
    grid_after: optional u64 = "gridAfter";
    control_id: optional i64 = "controlId";
    page_restart: optional u64 = "restart";
}

