//! `Any`, the JSON-like value type, taken from yrs 0.27.4 (`any.rs` and its serde
//! impls). The lib0 binary encoding is left out.

use std::collections::HashMap;
use std::convert::TryFrom;
use std::fmt;
use std::sync::Arc;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const F64_MAX_SAFE_INTEGER: f64 = (i64::pow(2, 53) - 1) as f64;
pub const F64_MIN_SAFE_INTEGER: f64 = -F64_MAX_SAFE_INTEGER;

#[derive(Debug, Clone, PartialEq)]
pub enum Any {
    Null,
    Undefined,
    Bool(bool),
    Number(f64),
    BigInt(i64),
    String(Arc<str>),
    Buffer(Arc<[u8]>),
    Array(Arc<[Any]>),
    Map(Arc<HashMap<String, Any>>),
}

impl Any {
    pub fn cast<T>(self) -> Result<T, Self>
    where
        T: TryFrom<Any, Error = Any>,
    {
        T::try_from(self)
    }

    pub fn from_json(src: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(src)
    }

    /// Appends this value to `buf` as JSON.
    pub fn to_json(&self, buf: &mut String) {
        if let Ok(json) = serde_json::to_string(self) {
            buf.push_str(&json);
        }
    }
}

impl fmt::Display for Any {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Any::Null => f.write_str("null"),
            Any::Undefined => f.write_str("undefined"),
            Any::Bool(value) => write!(f, "{value}"),
            Any::Number(value) => write!(f, "{value}"),
            Any::BigInt(value) => write!(f, "{value}"),
            Any::String(value) => f.write_str(value),
            Any::Array(values) => {
                f.write_str("[")?;
                for (i, value) in values.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    value.fmt(f)?;
                }
                f.write_str("]")
            }
            Any::Map(entries) => {
                f.write_str("{")?;
                for (i, (key, value)) in entries.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{key}: {value}")?;
                }
                f.write_str("}")
            }
            Any::Buffer(value) => {
                f.write_str("0x")?;
                for byte in value.iter() {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

macro_rules! impl_number {
    ($($t:ty),*) => {$(
        impl TryFrom<Any> for $t {
            type Error = Any;

            fn try_from(v: Any) -> Result<Self, Self::Error> {
                match v {
                    Any::Number(num) => Ok(num as Self),
                    Any::BigInt(num) => Ok(num as Self),
                    other => Err(other),
                }
            }
        }
    )*};
}
impl_number!(f32, f64, i16, i32, u16, u32, i64, isize, u64, usize);

macro_rules! impl_from_small {
    ($($t:ty),*) => {$(
        impl From<$t> for Any {
            fn from(v: $t) -> Self {
                Any::Number(v as f64)
            }
        }
    )*};
}
impl_from_small!(f32, f64, i16, i32, u16, u32);

macro_rules! impl_from_big {
    ($($t:ty),*) => {$(
        impl From<$t> for Any {
            fn from(value: $t) -> Self {
                let v = value as f64;
                if (F64_MIN_SAFE_INTEGER..=F64_MAX_SAFE_INTEGER).contains(&v) {
                    Any::Number(v)
                } else {
                    Any::BigInt(value as i64)
                }
            }
        }
    )*};
}
impl_from_big!(i64, isize);

impl TryFrom<u64> for Any {
    type Error = u64;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if value > i64::MAX as u64 {
            return Err(value);
        }
        let v = value as f64;
        if v <= F64_MAX_SAFE_INTEGER {
            Ok(Any::Number(v))
        } else {
            Ok(Any::BigInt(v as i64))
        }
    }
}

impl TryFrom<usize> for Any {
    type Error = usize;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        Any::try_from(value as u64).map_err(|_| value)
    }
}

impl From<bool> for Any {
    fn from(value: bool) -> Self {
        Any::Bool(value)
    }
}

impl TryFrom<Any> for bool {
    type Error = Any;

    fn try_from(v: Any) -> Result<Self, Self::Error> {
        match v {
            Any::Bool(value) => Ok(value),
            other => Err(other),
        }
    }
}

impl From<String> for Any {
    fn from(value: String) -> Self {
        Any::String(value.into())
    }
}

impl TryFrom<Any> for String {
    type Error = Any;

    fn try_from(v: Any) -> Result<Self, Self::Error> {
        match v {
            Any::String(value) => Ok(value.to_string()),
            other => Err(other),
        }
    }
}

impl From<&str> for Any {
    fn from(value: &str) -> Self {
        Any::String(value.into())
    }
}

impl From<Arc<str>> for Any {
    fn from(value: Arc<str>) -> Self {
        Any::String(value)
    }
}

impl TryFrom<Any> for Arc<str> {
    type Error = Any;

    fn try_from(v: Any) -> Result<Self, Self::Error> {
        match v {
            Any::String(value) => Ok(value),
            other => Err(other),
        }
    }
}

impl From<Vec<u8>> for Any {
    fn from(value: Vec<u8>) -> Self {
        Any::Buffer(value.into())
    }
}

impl TryFrom<Any> for Vec<u8> {
    type Error = Any;

    fn try_from(v: Any) -> Result<Self, Self::Error> {
        match v {
            Any::Buffer(value) => Ok(value.to_vec()),
            other => Err(other),
        }
    }
}

impl From<Arc<[u8]>> for Any {
    fn from(value: Arc<[u8]>) -> Self {
        Any::Buffer(value)
    }
}

impl TryFrom<Any> for Arc<[u8]> {
    type Error = Any;

    fn try_from(v: Any) -> Result<Self, Self::Error> {
        match v {
            Any::Buffer(value) => Ok(value),
            other => Err(other),
        }
    }
}

impl From<&[u8]> for Any {
    fn from(value: &[u8]) -> Self {
        Any::Buffer(value.into())
    }
}

impl<T: Into<Any>> From<Option<T>> for Any {
    fn from(v: Option<T>) -> Any {
        v.map_or(Any::Null, Into::into)
    }
}

impl<T: Into<Any>> From<Vec<T>> for Any {
    fn from(v: Vec<T>) -> Any {
        Any::Array(v.into_iter().map(Into::into).collect())
    }
}

impl<T: Into<Any>> From<HashMap<String, T>> for Any {
    fn from(v: HashMap<String, T>) -> Any {
        Any::Map(Arc::new(
            v.into_iter().map(|(k, v)| (k, v.into())).collect(),
        ))
    }
}

impl Serialize for Any {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Any::Null | Any::Undefined => serializer.serialize_none(),
            Any::Bool(value) => serializer.serialize_bool(*value),
            Any::Number(value) => {
                let value = *value;
                // Integers are written as integers, as JavaScript would.
                if value as i64 as f64 == value {
                    serializer.serialize_i64(value as i64)
                } else {
                    serializer.serialize_f64(value)
                }
            }
            Any::BigInt(value) => serializer.serialize_i64(*value),
            Any::String(value) => serializer.serialize_str(value),
            Any::Array(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values.iter() {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Any::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries.iter() {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
            Any::Buffer(buf) => serializer.serialize_bytes(buf),
        }
    }
}

impl<'de> Deserialize<'de> for Any {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AnyVisitor;

        impl<'de> Visitor<'de> for AnyVisitor {
            type Value = Any;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("enum Any")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Any, E> {
                Ok(Any::Bool(v))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Any, E> {
                Ok(Any::from(v))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Any, E> {
                Any::try_from(v).map_err(|v| E::custom(format!("Value {v} out of range for i64")))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Any, E> {
                Ok(Any::Number(v))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Any, E> {
                Ok(Any::from(v))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Any, E> {
                Ok(Any::from(v))
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Any, E> {
                Ok(Any::from(v))
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Any, E> {
                Ok(Any::from(v))
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Any, E> {
                Ok(Any::Null)
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Any, D::Error> {
                Any::deserialize(d)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Any, E> {
                Ok(Any::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Any, A::Error> {
                let mut vec = Vec::new();
                while let Some(value) = seq.next_element()? {
                    vec.push(value);
                }
                Ok(Any::Array(vec.into()))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Any, A::Error> {
                let mut entries = HashMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    entries.insert(key, value);
                }
                Ok(Any::Map(Arc::new(entries)))
            }
        }

        deserializer.deserialize_any(AnyVisitor)
    }
}
