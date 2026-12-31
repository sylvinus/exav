// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Word paragraph identities (`w14:paraId`): value rules, allocation, the
//! package inventory, and identity patches applied in place to source XML.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use exav_render_ooxml::shim::quick_xml::Reader;
use exav_render_ooxml::shim::quick_xml::events::Event;

pub const W14_NAMESPACE: &str = "http://schemas.microsoft.com/office/word/2010/wordml";
/// Largest paragraph ID Word accepts; the value must stay below `0x80000000`.
pub const MAX_PARAGRAPH_ID: u32 = 0x7FFF_FFFF;
/// Largest paragraph ID [`allocate_paragraph_id`] generates; it never generates zero.
pub const MAX_GENERATED_PARAGRAPH_ID: u32 = 0x7FFF_FFFE;
const PROBES: u32 = 64;

/// Parses an authored paragraph ID: eight hexadecimal digits in either case, at
/// most [`MAX_PARAGRAPH_ID`].
pub fn parse_paragraph_id(value: &str) -> Option<u32> {
    if value.len() != 8 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(value, 16)
        .ok()
        .filter(|id| *id <= MAX_PARAGRAPH_ID)
}

pub fn format_paragraph_id(id: u32) -> String {
    format!("{id:08X}")
}

/// The `attempt`-th allocation candidate for `owner`: FNV-1a over the owner's
/// UTF-8, a `0xFF` separator and the little-endian attempt, mapped into
/// `1..=MAX_GENERATED_PARAGRAPH_ID`.
pub fn paragraph_id_candidate(owner: &str, attempt: u32) -> u32 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in owner.bytes().chain([0xFF]).chain(attempt.to_le_bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    1 + (hash % u64::from(MAX_GENERATED_PARAGRAPH_ID)) as u32
}

/// Allocates deterministically for `owner`: the first of 64 hashed candidates
/// `occupied` lacks, else the smallest ID it lacks. `None` only when no ID is
/// free.
pub fn allocate_paragraph_id(owner: &str, occupied: &BTreeSet<u32>) -> Option<u32> {
    allocate_paragraph_id_where(owner, |id| occupied.contains(&id))
}

/// [`allocate_paragraph_id`] over an occupancy test, for IDs held in several sets.
pub fn allocate_paragraph_id_where(owner: &str, occupied: impl Fn(u32) -> bool) -> Option<u32> {
    allocate_below(owner, occupied, MAX_GENERATED_PARAGRAPH_ID)
}

fn allocate_below(owner: &str, occupied: impl Fn(u32) -> bool, max: u32) -> Option<u32> {
    (0..PROBES)
        .map(|attempt| paragraph_id_candidate(owner, attempt))
        .find(|id| *id <= max && !occupied(*id))
        .or_else(|| (1..=max).find(|id| !occupied(*id)))
}

/// Every valid paragraph ID an XML part of the package already uses: the
/// `paraId` and `paraIdParent` attributes of stories, notes, comments, their
/// companion parts and nested XML alike, each part counted once.
pub fn package_paragraph_ids(parts: &[(String, Vec<u8>)]) -> BTreeSet<u32> {
    let mut ids = BTreeSet::new();
    for (path, bytes) in parts {
        if path.to_ascii_lowercase().ends_with(".xml") {
            ids.extend(paragraph_id_attributes(bytes));
        }
    }
    ids
}

/// The valid values of every `paraId` and `paraIdParent` attribute of one
/// XML part, decoded and unescaped as the parser reads them.
pub fn paragraph_id_attributes(xml: &[u8]) -> BTreeSet<u32> {
    let mut ids = BTreeSet::new();
    let mut reader = Reader::from_reader(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(element) | Event::Empty(element)) => {
                for attribute in element.attributes().flatten() {
                    if !matches!(
                        attribute.key.local_name().as_ref(),
                        b"paraId" | b"paraIdParent"
                    ) {
                        continue;
                    }
                    #[allow(deprecated)]
                    let value = attribute.decode_and_unescape_value(reader.decoder());
                    if let Some(id) = value.ok().as_deref().and_then(parse_paragraph_id) {
                        ids.insert(id);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
    ids
}

/// One `w:p` start tag of a part; ordinals count them in document order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParagraphOccurrence {
    pub ordinal: u32,
    /// Byte range of the start tag.
    pub tag: Range<usize>,
    /// The authored paragraph ID, unescaped: `w14:paraId`, else `paraId`, else `w:paraId`.
    pub para_id: Option<String>,
    /// The unescaped `w:id` of the enclosing `w:comment`, `w:footnote` or `w:endnote`.
    pub item_id: Option<String>,
}

pub(crate) struct Tag<'a> {
    pub(crate) range: Range<usize>,
    pub(crate) name: &'a str,
    pub(crate) end: bool,
    pub(crate) empty: bool,
    pub(crate) attributes: Vec<(&'a str, Range<usize>)>,
}

/// Walks the tags of `xml` in order, skipping comments, CDATA, processing
/// instructions and declarations. `None` on an unterminated construct.
pub(crate) fn tags(xml: &str) -> Option<Vec<Tag<'_>>> {
    let mut all = Vec::new();
    each_tag(xml, |tag| all.push(tag))?;
    Some(all)
}

fn each_tag<'a>(xml: &'a str, mut visit: impl FnMut(Tag<'a>)) -> Option<()> {
    #[cfg(any())]
    TAGGED_BYTES.fetch_add(xml.len(), std::sync::atomic::Ordering::Relaxed);
    let bytes = xml.as_bytes();
    let mut cursor = 0;
    while let Some(relative) = xml[cursor..].find('<') {
        let start = cursor + relative;
        let rest = &xml[start..];
        let skip = if rest.starts_with("<!--") {
            Some("-->")
        } else if rest.starts_with("<![CDATA[") {
            Some("]]>")
        } else if rest.starts_with("<?") {
            Some("?>")
        } else {
            None
        };
        if let Some(terminator) = skip {
            cursor = start + rest.find(terminator)? + terminator.len();
            continue;
        }
        let mut quote = None;
        let mut close = None;
        for (offset, byte) in bytes[start + 1..].iter().enumerate() {
            match (quote, *byte) {
                (None, b'"' | b'\'') => quote = Some(*byte),
                (Some(current), byte) if current == byte => quote = None,
                (None, b'>') => {
                    close = Some(start + 1 + offset);
                    break;
                }
                _ => {}
            }
        }
        let close = close?;
        cursor = close + 1;
        if rest.starts_with("<!") {
            continue;
        }
        let end = rest.starts_with("</");
        let inner = &xml[start + if end { 2 } else { 1 }..close];
        let name_end = inner
            .find(|character: char| character.is_ascii_whitespace() || character == '/')
            .unwrap_or(inner.len());
        let name = &inner[..name_end];
        let empty = !end && inner.trim_end().ends_with('/');
        let mut attributes = Vec::new();
        if !end {
            let base = start + 1;
            let mut position = name_end;
            let text = inner.as_bytes();
            loop {
                while position < text.len() && text[position].is_ascii_whitespace() {
                    position += 1;
                }
                if position >= text.len() || text[position] == b'/' {
                    break;
                }
                let key_start = position;
                while position < text.len()
                    && !text[position].is_ascii_whitespace()
                    && text[position] != b'='
                {
                    position += 1;
                }
                let key = &inner[key_start..position];
                while position < text.len() && text[position] != b'"' && text[position] != b'\'' {
                    position += 1;
                }
                let quote = *text.get(position)?;
                let value_start = position + 1;
                let value_end = value_start + inner[value_start..].find(quote as char)?;
                attributes.push((key, base + value_start..base + value_end));
                position = value_end + 1;
            }
        }
        visit(Tag {
            range: start..close + 1,
            name,
            end,
            empty,
            attributes,
        });
    }
    Some(())
}

/// An attribute value as the parser reads it; `None` when it does not unescape.
pub(crate) fn unescaped(xml: &str, range: Range<usize>) -> Option<String> {
    exav_render_ooxml::shim::quick_xml::escape::unescape(&xml[range])
        .ok()
        .map(|value| value.into_owned())
}

pub(crate) fn attribute<'a>(tag: &Tag<'a>, name: &str) -> Option<Range<usize>> {
    tag.attributes
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, range)| range.clone())
}

/// Which of a `w:p` element's attribute names is its Word 2010 `paraId`: one
/// whose prefix `resolve` binds to that namespace, else a literal
/// `w14:paraId` when `w14` is unbound.
pub fn word_para_id_name<'a, 'b>(
    names: impl IntoIterator<Item = &'a str>,
    resolve: impl Fn(&str) -> Option<&'b str>,
) -> Option<&'a str> {
    let mut unbound = None;
    for name in names {
        let Some((prefix, "paraId")) = name.split_once(':') else {
            continue;
        };
        match resolve(prefix) {
            Some(W14_NAMESPACE) => return Some(name),
            None if prefix == "w14" => unbound = Some(name),
            _ => {}
        }
    }
    unbound
}

/// The namespace declarations in scope while walking a part's tags.
#[derive(Default)]
struct Scopes<'a>(Vec<Vec<(&'a str, &'a str)>>);

impl<'a> Scopes<'a> {
    fn enter(&mut self, xml: &'a str, tag: &Tag<'a>) {
        self.0.push(
            tag.attributes
                .iter()
                .filter_map(|(key, range)| {
                    Some((key.strip_prefix("xmlns:")?, xml[range.clone()].trim()))
                })
                .collect(),
        );
    }

    fn leave(&mut self) {
        self.0.pop();
    }

    fn resolve(&self, prefix: &str) -> Option<&'a str> {
        self.0.iter().rev().find_map(|scope| {
            scope
                .iter()
                .find(|(bound, _)| *bound == prefix)
                .map(|(_, uri)| *uri)
        })
    }

    /// The Word 2010 `paraId` attribute of `tag`; see [`word_para_id_name`].
    fn word_para_id(&self, tag: &Tag<'_>) -> Option<Range<usize>> {
        let name = word_para_id_name(tag.attributes.iter().map(|(key, _)| *key), |prefix| {
            self.resolve(prefix)
        })?;
        attribute(tag, name)
    }

    /// The value range of the paragraph ID attribute the parser reads, in its order.
    fn para_id(&self, tag: &Tag<'_>) -> Option<Range<usize>> {
        self.word_para_id(tag)
            .or_else(|| attribute(tag, "paraId"))
            .or_else(|| attribute(tag, "w:paraId"))
    }
}

/// Walks the tags of `xml` with the namespace bindings in scope at each start
/// tag; `visit` sees every tag, end tags included.
fn walk<'a>(xml: &'a str, mut visit: impl FnMut(&Tag<'a>, &Scopes<'a>)) -> Option<()> {
    let mut scopes = Scopes::default();
    each_tag(xml, |tag| {
        if tag.end {
            visit(&tag, &scopes);
            scopes.leave();
            return;
        }
        scopes.enter(xml, &tag);
        visit(&tag, &scopes);
        if tag.empty {
            scopes.leave();
        }
    })
}

/// Every `w:p` start tag of a part in document order. `None` when the XML
/// cannot be scanned.
pub fn paragraph_occurrences(xml: &str) -> Option<Vec<ParagraphOccurrence>> {
    let mut items: Vec<Option<String>> = Vec::new();
    let mut occurrences = Vec::new();
    walk(xml, |tag, scopes| match tag.name {
        "w:comment" | "w:footnote" | "w:endnote" => {
            if tag.end {
                items.pop();
            } else if !tag.empty {
                items.push(attribute(tag, "w:id").and_then(|range| unescaped(xml, range)));
            }
        }
        "w:p" if !tag.end => {
            exav_render_ooxml::ooxml_opc::progress::tick();
            occurrences.push(ParagraphOccurrence {
                ordinal: occurrences.len() as u32,
                para_id: scopes.para_id(tag).and_then(|range| unescaped(xml, range)),
                item_id: items.last().cloned().flatten(),
                tag: tag.range.clone(),
            });
        }
        _ => {}
    })?;
    Some(occurrences)
}

