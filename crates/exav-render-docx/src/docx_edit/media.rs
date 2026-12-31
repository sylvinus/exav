// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The images of an opened package, by `media:{n}` token.
//!
//! Opening parses images as tokens naming their package part
//! ([`docx_parse::media::MediaTable`]). Seeding writes those tokens into the
//! stories only when asked to; by default it writes the parts' `data:` URLs,
//! which every replica can read, and remembers a keyed digest of each so that
//! layout, display lists and frames still carry the short token. A host
//! resolving tokens reads the bytes from the same package.

use std::collections::HashMap;
use std::hash::Hasher;
use std::sync::{Arc, Mutex};

use crate::docx_parse::media::{MediaTable, media_token, media_token_index};
use serde_json::Value;
use exav_render_ooxml::shim::yrs::Any;

use crate::docx_edit::raw::RawOp;
use crate::docx_edit::{SegmentContent, StorySegment};

/// Digests of the `data:` URLs seeding wrote, each to the index of the part
/// it came from.
#[derive(Clone, Debug, Default)]
pub struct MediaSources(Arc<Sources>);

#[derive(Debug, Default)]
struct Sources {
    key: (u64, u64),
    parts: HashMap<u64, u32>,
    seen: Mutex<Seen<u32>>,
    json: Mutex<Seen<Arc<str>>>,
}

/// Sources found to match, by address. Holding each keeps its address from
/// naming another string; an entry only the cache still holds is dropped once
/// the cache has doubled since it was last pruned.
#[derive(Debug, Default)]
struct Seen<T> {
    sources: HashMap<usize, (Arc<str>, T)>,
    prune_at: usize,
}

impl<T> Seen<T> {
    fn new(sources: HashMap<usize, (Arc<str>, T)>) -> Self {
        let prune_at = Self::next_prune(sources.len());
        Self { sources, prune_at }
    }

    fn next_prune(len: usize) -> usize {
        (len * 2).max(64)
    }

    fn insert(&mut self, address: usize, source: Arc<str>, value: T) {
        if self.sources.len() >= self.prune_at {
            self.sources
                .retain(|_, (source, _)| Arc::strong_count(source) > 1);
            self.prune_at = Self::next_prune(self.sources.len());
        }
        self.sources.insert(address, (source, value));
    }
}

impl PartialEq for MediaSources {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.0.key == other.0.key && self.0.parts == other.0.parts)
    }
}

impl MediaSources {
    pub fn is_empty(&self) -> bool {
        self.0.parts.is_empty()
    }

    /// The token of the part a `data:` image source seeding wrote came from.
    pub fn token(&self, src: &Arc<str>) -> Option<String> {
        if self.is_empty() || !src.starts_with("data:") {
            return None;
        }
        let address = Arc::as_ptr(src) as *const u8 as usize;
        let mut seen = self.0.seen.lock().unwrap();
        let index = match seen.sources.get(&address) {
            Some((_, index)) => *index,
            None => {
                let index = *self.0.parts.get(&self.digest(src))?;
                seen.insert(address, Arc::clone(src), index);
                index
            }
        };
        Some(media_token(index as usize))
    }

    /// [`Self::token`] for a source read out of JSON.
    pub fn token_of(&self, src: &str) -> Option<String> {
        if self.is_empty() || !src.starts_with("data:") {
            return None;
        }
        self.0
            .parts
            .get(&self.digest(src))
            .map(|index| media_token(*index as usize))
    }

    pub(crate) fn tokenized_json(&self, source: &Arc<str>, depth: usize) -> Arc<str> {
        if self.is_empty() {
            return Arc::clone(source);
        }
        let address = Arc::as_ptr(source) as *const u8 as usize;
        let mut seen = self.0.json.lock().unwrap();
        if let Some((_, json)) = seen.sources.get(&address) {
            return Arc::clone(json);
        }
        let Ok(mut value) = crate::docx_parse::json::reparse_scanned_model::<Value>(source, depth) else {
            return Arc::clone(source);
        };
        self.tokenize_json(&mut value);
        let json: Arc<str> = value.to_string().into();
        seen.insert(address, Arc::clone(source), Arc::clone(&json));
        json
    }

    fn tokenize_json(&self, value: &mut Value) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(src)) = map.get_mut("src")
                    && let Some(token) = self.token_of(src)
                {
                    *src = token;
                }
                for value in map.values_mut() {
                    self.tokenize_json(value);
                }
            }
            Value::Array(items) => {
                for value in items {
                    self.tokenize_json(value);
                }
            }
            _ => {}
        }
    }

    fn digest(&self, src: &str) -> u64 {
        digest(self.0.key, src)
    }

}

/// SipHash-2-4 of the whole source under a per-document random key: equal
/// sources share a digest, and no peer can make another source match one.
#[allow(deprecated)]
fn digest(key: (u64, u64), src: &str) -> u64 {
    let mut hasher = std::hash::SipHasher::new_with_keys(key.0, key.1);
    hasher.write(src.as_bytes());
    hasher.finish()
}

/// Payload keys whose string is the JSON of a parsed object that can hold
/// images.
const JSON_PAYLOADS: &[&str] = &[
    "shapeJson",
    "textBoxJson",
    "chartJson",
    "fieldData",
    "propertiesJson",
];

/// Replaces the tokens of seed `ops` with the `data:` URLs of their parts,
/// each built once and shared. With `layout_tokens`, returns the sources that
/// let layout carry the tokens again. Fails when a part cannot be read, as
/// inflating the whole package would.
pub(crate) fn write_data_urls<'a>(
    ops: impl IntoIterator<Item = &'a mut RawOp>,
    table: &MediaTable,
    layout_tokens: bool,
) -> Result<MediaSources, String> {
    let mut writer = DataUrls::new(table);
    writer.keep_json_sources = layout_tokens;
    for op in ops {
        match op {
            RawOp::InsertEmbed { payload, .. } => {
                for (key, value) in payload.iter_mut() {
                    writer.any(key, value);
                }
            }
            RawOp::SetEmbedAttr { key, value, .. } => writer.any(key, value),
            RawOp::SetComment { body, .. } => writer.any("", body),
            RawOp::Insert { .. }
            | RawOp::Delete { .. }
            | RawOp::Format { .. }
            | RawOp::RemoveComment { .. }
            | RawOp::SetRawMark { .. } => {}
        }
    }
    if let Some(error) = writer.error {
        return Err(error);
    }
    if !layout_tokens {
        return Ok(MediaSources::default());
    }
    let [k0, k1] = crate::docx_edit::identity::entropy();
    let key = (k0, k1);
    let mut parts = HashMap::new();
    let mut seen = HashMap::new();
    for (index, url) in writer.urls {
        if let Some(url) = url {
            let index = index as u32;
            parts
                .entry(digest(key, &url))
                .and_modify(|kept: &mut u32| *kept = (*kept).min(index))
                .or_insert(index);
            seen.insert(Arc::as_ptr(&url) as *const u8 as usize, (url, index));
        }
    }
    Ok(MediaSources(Arc::new(Sources {
        key,
        parts,
        seen: Mutex::new(Seen::new(seen)),
        json: Mutex::new(Seen::new(writer.json_sources)),
    })))
}

/// Writes the `data:` URLs of a story's segments a chunk at a time.
pub(crate) struct SegmentDataUrls {
    urls: HashMap<usize, Option<Arc<str>>>,
    budget: Option<usize>,
    spent: bool,
    error: Option<String>,
}

impl SegmentDataUrls {
    pub(crate) fn new(budget: Option<usize>) -> Self {
        Self {
            urls: HashMap::new(),
            budget,
            spent: false,
            error: None,
        }
    }

    pub(crate) fn write(&mut self, segments: &mut [StorySegment], table: &MediaTable) {
        let mut writer = DataUrls::new(table);
        writer.urls = std::mem::take(&mut self.urls);
        writer.budget = self.budget;
        writer.spent = self.spent;
        writer.error = self.error.take();
        writer.segments(segments);
        self.urls = writer.urls;
        self.budget = writer.budget;
        self.spent = writer.spent;
        self.error = writer.error;
    }

    /// What is left of the budget.
    pub(crate) fn budget(&self) -> Option<usize> {
        self.budget
    }

    /// Whether the budget ran out.
    pub(crate) fn spent(&self) -> bool {
        self.spent
    }

    /// Whether a part's URL could not be read.
    pub(crate) fn failed(&self) -> bool {
        self.error.is_some()
    }
}

impl DataUrls<'_> {
    fn segments(&mut self, segments: &mut [StorySegment]) {
        for segment in segments {
            if self.spent {
                return;
            }
            let payload = match &mut segment.content {
                SegmentContent::Pilcrow(properties) => Some(&mut properties.values),
                SegmentContent::OtherEmbed { payload, .. } => Some(payload),
                SegmentContent::Text(_) => None,
            };
            if let Some(payload) = payload {
                for (key, value) in payload.iter_mut() {
                    self.any(key, value);
                }
            }
            for (key, value) in segment.attributes.iter_mut() {
                self.any(key, value);
            }
        }
    }
}

/// Takes `bytes` off `budget` when it has one; false, marking it `spent`, when they do not fit.
fn spend(budget: &mut Option<usize>, spent: &mut bool, bytes: usize) -> bool {
    let Some(left) = budget else {
        return true;
    };
    match left.checked_sub(bytes) {
        Some(rest) => {
            *left = rest;
            true
        }
        None => {
            *spent = true;
            false
        }
    }
}

struct DataUrls<'a> {
    table: &'a MediaTable,
    urls: HashMap<usize, Option<Arc<str>>>,
    error: Option<String>,
    budget: Option<usize>,
    spent: bool,
    keep_json_sources: bool,
    json_sources: HashMap<usize, (Arc<str>, Arc<str>)>,
}

impl<'a> DataUrls<'a> {
    fn new(table: &'a MediaTable) -> Self {
        Self {
            table,
            urls: HashMap::new(),
            error: None,
            budget: None,
            spent: false,
            keep_json_sources: false,
            json_sources: HashMap::new(),
        }
    }

    fn url(&mut self, index: usize) -> Option<Arc<str>> {
        let table = self.table;
        if let Some(left) = self.budget
            && !self.urls.contains_key(&index)
            && table.data_url_len(index).is_none_or(|len| len > left)
        {
            self.spent = true;
            return None;
        }
        let error = &mut self.error;
        self.urls
            .entry(index)
            .or_insert_with(|| match table.data_url(index) {
                Ok(url) => Some(Arc::from(url)),
                Err(message) => {
                    error.get_or_insert(message);
                    None
                }
            })
            .clone()
    }

    fn any(&mut self, key: &str, value: &mut Any) {
        if let Some(written) = self.written(key, value) {
            *value = written;
        }
    }

    /// `value` with its tokens written as URLs, or `None` when it has none.
    fn written(&mut self, key: &str, value: &Any) -> Option<Any> {
        if self.spent {
            return None;
        }
        match value {
            Any::String(text) if key == "src" => media_token_index(text)
                .and_then(|index| self.url(index))
                .filter(|url| spend(&mut self.budget, &mut self.spent, url.len()))
                .map(Any::String),
            Any::String(text)
                if JSON_PAYLOADS.contains(&key) && text.contains("\"src\":\"media:") =>
            {
                let source: Arc<str> = self.json(text).into();
                if self.keep_json_sources && matches!(key, "shapeJson" | "textBoxJson") {
                    self.json_sources.insert(
                        Arc::as_ptr(&source) as *const u8 as usize,
                        (Arc::clone(&source), Arc::clone(text)),
                    );
                }
                Some(Any::String(source))
            }
            Any::Array(items) => {
                let written: Vec<Option<Any>> =
                    items.iter().map(|item| self.written("", item)).collect();
                written.iter().any(Option::is_some).then(|| {
                    Any::Array(
                        written
                            .into_iter()
                            .zip(items.iter())
                            .map(|(written, item)| written.unwrap_or_else(|| item.clone()))
                            .collect::<Vec<_>>()
                            .into(),
                    )
                })
            }
            Any::Map(map) => {
                let written: Vec<(&String, Any)> = map
                    .iter()
                    .filter_map(|(key, item)| Some((key, self.written(key, item)?)))
                    .collect();
                (!written.is_empty()).then(|| {
                    let mut map = (**map).clone();
                    for (key, item) in written {
                        map.insert(key.clone(), item);
                    }
                    Any::Map(Arc::new(map))
                })
            }
            _ => None,
        }
    }

    /// `json` with each `"src":"media:{n}"` holding the part's `data:` URL.
    fn json(&mut self, json: &str) -> String {
        const KEY: &str = "\"src\":\"";
        let mut sources = Vec::new();
        let mut len = json.len();
        let mut rest = json;
        while let Some(at) = rest.find(KEY) {
            let value = &rest[at + KEY.len()..];
            let end = value.find('"').unwrap_or(value.len());
            let url = media_token_index(&value[..end])
                .and_then(|index| self.url(index))
                .filter(|url| spend(&mut self.budget, &mut self.spent, url.len()));
            if let Some(url) = &url {
                len = len.wrapping_sub(end).wrapping_add(url.len());
            }
            sources.push((&rest[..at + KEY.len()], &value[..end], url));
            rest = &value[end..];
        }
        if !spend(&mut self.budget, &mut self.spent, json.len()) {
            return String::new();
        }
        let mut out = String::with_capacity(len);
        for (before, token, url) in sources {
            out.push_str(before);
            out.push_str(url.as_deref().unwrap_or(token));
        }
        out.push_str(rest);
        out
    }
}

