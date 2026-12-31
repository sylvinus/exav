// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::sync::Arc;

use crate::docx_parse::media::{MediaTable};
use exav_render_ooxml::ooxml_opc::{PackageBytes, RetainedPackage};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use exav_render_ooxml::shim::sha2::{Digest, Sha256};
use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
use exav_render_ooxml::shim::yrs::{ReadTxn, Transact, Update};

use crate::docx_edit::EditingDoc;
use crate::docx_edit::identity::{SourceIndex, SourcePackage};
use crate::docx_edit::seed::SourceMetadata;

#[derive(Debug, Eq, PartialEq)]
pub enum PeerMetadataError {
    MissingSource,
    SourceRequired,
    NonEmptyDocument,
    InvalidState(String),
    BadMagic,
    UnsupportedVersion(u32),
    ShapeMismatch,
    Truncated,
    InvalidLength,
    Json(String),
    InvalidMetadata(String),
    SourceMismatch,
    Package(String),
}

impl fmt::Display for PeerMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSource => {
                f.write_str("peer metadata requires an indexed source and media")
            }
            Self::SourceRequired => f.write_str("peer bootstrap requires retained source bytes"),
            Self::NonEmptyDocument => f.write_str("peer bootstrap requires an empty document"),
            Self::InvalidState(error) => write!(f, "invalid peer state: {error}"),
            Self::BadMagic => f.write_str("invalid peer metadata magic"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported peer metadata version {version}")
            }
            Self::ShapeMismatch => f.write_str("peer metadata shape fingerprint mismatch"),
            Self::Truncated => f.write_str("truncated peer metadata"),
            Self::InvalidLength => f.write_str("invalid peer metadata section length"),
            Self::Json(error) => write!(f, "invalid peer metadata JSON: {error}"),
            Self::InvalidMetadata(error) => write!(f, "invalid peer metadata: {error}"),
            Self::SourceMismatch => f.write_str("peer metadata retained source mismatch"),
            Self::Package(error) => write!(f, "invalid peer retained package: {error}"),
        }
    }
}

impl std::error::Error for PeerMetadataError {}

impl PeerMetadataError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingSource => "missing-source",
            Self::SourceRequired => "source-required",
            Self::NonEmptyDocument => "non-empty-document",
            Self::InvalidState(_) => "invalid-state",
            Self::BadMagic => "bad-magic",
            Self::UnsupportedVersion(_) => "unsupported-version",
            Self::ShapeMismatch => "shape-mismatch",
            Self::Truncated => "truncated",
            Self::InvalidLength => "invalid-length",
            Self::Json(_) => "invalid-json",
            Self::InvalidMetadata(_) => "invalid-metadata",
            Self::SourceMismatch => "source-mismatch",
            Self::Package(_) => "invalid-package",
        }
    }
}

impl EditingDoc {
}

pub(crate) fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

pub(crate) mod sorted_map {
    use super::*;

    pub fn serialize<S, K, V>(map: &HashMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Ord + Serialize,
        V: Serialize,
    {
        let mut entries: Vec<_> = map.iter().collect();
        crate::docx_edit::sort::sort_by(&mut entries, &|a, b| a.0.cmp(b.0));
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<HashMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Eq + Hash + Deserialize<'de>,
        V: Deserialize<'de>,
    {
        let entries = Vec::<(K, V)>::deserialize(deserializer)?;
        let mut map = HashMap::with_capacity(entries.len());
        for (key, value) in entries {
            if map.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate metadata map key"));
            }
        }
        Ok(map)
    }
}

pub(crate) mod sorted_set {
    use super::*;

    pub fn serialize<S, T>(set: &HashSet<T>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Ord + Serialize,
    {
        let mut values: Vec<_> = set.iter().collect();
        crate::docx_edit::sort::sort(&mut values);
        values.serialize(serializer)
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<HashSet<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Eq + Hash + Deserialize<'de>,
    {
        let values = Vec::<T>::deserialize(deserializer)?;
        let mut set = HashSet::with_capacity(values.len());
        for value in values {
            if !set.insert(value) {
                return Err(serde::de::Error::custom("duplicate metadata set value"));
            }
        }
        Ok(set)
    }
}

pub(crate) mod optional_map {
    use super::*;

    pub fn serialize<S, K, V>(map: &Option<HashMap<K, V>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Ord + Serialize,
        V: Serialize,
    {
        let entries = map.as_ref().map(|map| {
            let mut entries: Vec<_> = map.iter().collect();
            crate::docx_edit::sort::sort_by(&mut entries, &|a, b| a.0.cmp(b.0));
            entries
        });
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<Option<HashMap<K, V>>, D::Error>
    where
        D: Deserializer<'de>,
        K: Eq + Hash + Deserialize<'de>,
        V: Deserialize<'de>,
    {
        Option::<Vec<(K, V)>>::deserialize(deserializer)?
            .map(|entries| {
                let mut map = HashMap::with_capacity(entries.len());
                for (key, value) in entries {
                    if map.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate metadata map key"));
                    }
                }
                Ok(map)
            })
            .transpose()
    }
}

pub(crate) mod numbering {
    use super::*;

    pub fn serialize<S: Serializer>(
        numbering: &Arc<crate::docx_parse::NumberingMap>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        numbering.definitions.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Arc<crate::docx_parse::NumberingMap>, D::Error> {
        Ok(Arc::new(crate::docx_parse::NumberingMap {
            definitions: Deserialize::deserialize(deserializer)?,
            index: Default::default(),
        }))
    }
}

pub(crate) mod occurrences {
    use std::ops::Range;

    use crate::docx_parse::paragraph_identity::ParagraphOccurrence;

    use super::*;

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct WireOccurrence {
        ordinal: u32,
        tag: Range<usize>,
        #[serde(deserialize_with = "required_option")]
        para_id: Option<String>,
        #[serde(deserialize_with = "required_option")]
        item_id: Option<String>,
    }

    pub fn serialize<S: Serializer>(
        occurrences: &[ParagraphOccurrence],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let occurrences: Vec<_> = occurrences
            .iter()
            .map(|occurrence| WireOccurrence {
                ordinal: occurrence.ordinal,
                tag: occurrence.tag.clone(),
                para_id: occurrence.para_id.clone(),
                item_id: occurrence.item_id.clone(),
            })
            .collect();
        occurrences.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<ParagraphOccurrence>, D::Error> {
        Ok(Vec::<WireOccurrence>::deserialize(deserializer)?
            .into_iter()
            .map(|occurrence| ParagraphOccurrence {
                ordinal: occurrence.ordinal,
                tag: occurrence.tag,
                para_id: occurrence.para_id,
                item_id: occurrence.item_id,
            })
            .collect())
    }
}

pub(crate) mod steps {
    use super::*;
    use crate::docx_edit::structured::source::Step;

    #[derive(Deserialize, Serialize)]
    enum WireStep {
        Body,
        Footnote(String),
        Endnote(String),
        Comment(String),
        Block(usize),
        Row(usize),
        Cell(usize),
        Content,
    }

    pub fn serialize<S: Serializer>(steps: &[Step], serializer: S) -> Result<S::Ok, S::Error> {
        let steps = steps
            .iter()
            .map(|step| {
                Ok(match step {
                    Step::Body => WireStep::Body,
                    Step::Note("footnote", id) => WireStep::Footnote(id.clone()),
                    Step::Note("endnote", id) => WireStep::Endnote(id.clone()),
                    Step::Note(_, _) => {
                        return Err(serde::ser::Error::custom("unknown source note locator"));
                    }
                    Step::Comment(id) => WireStep::Comment(id.clone()),
                    Step::Block(index) => WireStep::Block(*index),
                    Step::Row(index) => WireStep::Row(*index),
                    Step::Cell(index) => WireStep::Cell(*index),
                    Step::Content => WireStep::Content,
                })
            })
            .collect::<Result<Vec<_>, S::Error>>()?;
        steps.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Step>, D::Error> {
        Ok(Vec::<WireStep>::deserialize(deserializer)?
            .into_iter()
            .map(|step| match step {
                WireStep::Body => Step::Body,
                WireStep::Footnote(id) => Step::Note("footnote", id),
                WireStep::Endnote(id) => Step::Note("endnote", id),
                WireStep::Comment(id) => Step::Comment(id),
                WireStep::Block(index) => Step::Block(index),
                WireStep::Row(index) => Step::Row(index),
                WireStep::Cell(index) => Step::Cell(index),
                WireStep::Content => Step::Content,
            })
            .collect())
    }
}

