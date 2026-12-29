// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::BTreeMap;

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use exav_office_base::shim::yrs::Any;

use crate::docx_edit::{SegmentContent, StorySegment};

pub(crate) fn segments_json_string(segments: &[StorySegment]) -> Result<String, serde_json::Error> {
    serde_json::to_string(&SegmentsJson(segments))
}

struct SegmentsJson<'a>(&'a [StorySegment]);
struct SegmentJson<'a>(&'a StorySegment);
struct AttrsJson<'a>(&'a BTreeMap<String, Any>);
struct AnyJson<'a>(&'a Any);

impl Serialize for SegmentsJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(SegmentJson))
    }
}

impl Serialize for SegmentJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let segment = self.0;
        let len = match &segment.content {
            SegmentContent::Text(_) => 3,
            _ => 4,
        };
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("attributes", &AttrsJson(&segment.attributes))?;
        match &segment.content {
            SegmentContent::Text(text) => {
                map.serialize_entry("kind", "text")?;
                map.serialize_entry("text", text)?;
            }
            SegmentContent::Pilcrow(properties) => {
                map.serialize_entry("kind", "pilcrow")?;
                map.serialize_entry("paraId", &properties.para_id)?;
                map.serialize_entry("properties", &AttrsJson(&properties.values))?;
            }
            SegmentContent::OtherEmbed { kind, payload } => {
                map.serialize_entry("embedKind", kind)?;
                map.serialize_entry("kind", "embed")?;
                map.serialize_entry("payload", &AttrsJson(payload))?;
            }
        }
        map.end()
    }
}

impl Serialize for AttrsJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(key, value)| (key, AnyJson(value))))
    }
}

impl Serialize for AnyJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Any::Array(values) => serializer.collect_seq(values.iter().map(AnyJson)),
            Any::Map(entries) => {
                let mut entries: Vec<_> = entries.iter().collect();
                entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
                serializer.collect_map(
                    entries
                        .into_iter()
                        .map(|(key, value)| (key, AnyJson(value))),
                )
            }
            value => value.serialize(serializer),
        }
    }
}

pub(crate) fn segments_json(
    segments: Vec<StorySegment>,
) -> Result<Vec<serde_json::Value>, serde_json::Error> {
    use serde_json::json;

    segments
        .into_iter()
        .map(|segment| {
            let attributes = serde_json::to_value(&segment.attributes)?;
            Ok(match segment.content {
                SegmentContent::Text(text) => {
                    json!({ "kind": "text", "text": text, "attributes": attributes })
                }
                SegmentContent::Pilcrow(properties) => json!({
                    "kind": "pilcrow",
                    "paraId": properties.para_id,
                    "properties": serde_json::to_value(&properties.values)?,
                    "attributes": attributes,
                }),
                SegmentContent::OtherEmbed { kind, payload } => {
                    json!({
                        "kind": "embed",
                        "embedKind": kind,
                        "payload": serde_json::to_value(&payload)?,
                        "attributes": attributes,
                    })
                }
            })
        })
        .collect()
}

