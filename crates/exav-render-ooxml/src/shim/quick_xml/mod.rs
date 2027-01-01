//! The one reader of the XML parts of an Office file: the part of quick-xml
//! 0.41's API the copied code calls, over quick-xml 0.42, with the limits and
//! the budget of [`super::guard`].
//!
//! A limit does not refuse the part. An attribute over a limit is left out and
//! a long text is cut; past the others the reader ends the part there: it gives
//! the end tags of the elements that are open, then the end of the file, so that
//! what came before is a whole tree. In each case the result is marked partial.
//!
//! Names and contents are UTF-8. A part in UTF-16, or one that declares an
//! encoding of one byte a character, is decoded when the reader is made; its
//! positions stay those of the part. Any other encoding is an error.

#![allow(dead_code)]

pub mod events;
pub mod name;
mod writer;

use std::borrow::Cow;
use std::io::Cursor;

use ::quick_xml::encoding::{EncodingError, detect_encoding};
use ::quick_xml::events as x;
use ::quick_xml::reader::Config;
pub use ::quick_xml::{Error, Result, XmlVersion, escape};

use self::events::Event;
use self::name::{NamespaceResolver, QName, ResolveResult};
pub use self::writer::Writer;
use super::guard::{self, Held, Limits, Reason};

pub mod reader {
    pub use super::{NsReader, Reader};
}

/// Contents are already UTF-8 when the copied code sees them.
#[derive(Clone, Copy, Debug)]
pub struct Decoder;

impl Decoder {
    pub fn decode<'b>(&self, bytes: &'b [u8]) -> std::result::Result<Cow<'b, str>, EncodingError> {
        Ok(Cow::Borrowed(std::str::from_utf8(bytes)?))
    }
}

/// A part that is not UTF-8, as text.
struct Decoded {
    reader: ::quick_xml::Reader<Cursor<String>>,
    buffer: Vec<u8>,
    utf16: bool,
    /// Where the reader is in the text, and the same place in the part.
    read: usize,
    position: u64,
    _held: Held,
}

impl Decoded {
    fn next(&mut self) -> Result<x::Event<'static>> {
        self.buffer.clear();
        let event = self.reader.read_event_into(&mut self.buffer)?.into_owned();
        let to = self.reader.buffer_position() as usize;
        let passed = &self.reader.get_ref().get_ref()[self.read..to];
        self.position += if self.utf16 {
            2 * passed.encode_utf16().count() as u64
        } else {
            passed.chars().count() as u64
        };
        self.read = to;
        Ok(event)
    }
}

/// `part` as text when it is not UTF-8; an error for an encoding not read.
fn decode(part: &[u8]) -> Result<Option<Decoded>> {
    let Some(detected) = detect_encoding(part) else {
        return Ok(None);
    };
    let mut encoding = detected.encoding();
    let utf16 = encoding.name().starts_with("UTF-16");
    if !utf16 {
        if !part.starts_with(b"<?xml") {
            return Ok(None);
        }
        let head = &part[..part.len().min(1024)];
        let Ok(x::Event::Decl(declaration)) = ::quick_xml::Reader::from_reader(head).read_event()
        else {
            return Ok(None);
        };
        match declaration.encoder() {
            // UTF-16 is not what a part that starts with ASCII can be.
            Some(declared) if !declared.name().starts_with("UTF-") => encoding = declared,
            _ => return Ok(None),
        }
    }
    let other = || Error::Encoding(EncodingError::Other(encoding));
    let bytes = &part[detected.bom_len()..];
    // A character of one byte takes up to three in UTF-8.
    let held = guard::hold(3 * bytes.len() as u64).map_err(|_| other())?;
    let text = encoding
        .decode_without_bom_handling_and_without_replacement(bytes)
        .ok_or_else(other)?
        .into_owned();
    if !utf16 && text.chars().count() != bytes.len() {
        return Err(other());
    }
    Ok(Some(Decoded {
        reader: ::quick_xml::Reader::from_reader(Cursor::new(text)),
        buffer: Vec::new(),
        utf16,
        read: 0,
        position: 0,
        _held: held,
    }))
}

/// An element that is open.
struct Open {
    name: usize,
    /// Namespaces it declares.
    namespaces: u64,
}

/// What the limits need to know of the part. Its size is bounded by them.
struct Bounds {
    limits: Limits,
    /// The names of the open elements, end to end.
    names: String,
    open: Vec<Open>,
    namespaces: u64,
    elements: u64,
    /// Bytes of text since the last tag.
    text: u64,
}

fn over(value: u64, limit: Option<u64>) -> bool {
    limit.is_some_and(|limit| value > limit)
}

impl Bounds {
    fn new() -> Self {
        Self {
            limits: guard::limits(),
            names: String::new(),
            open: Vec::new(),
            namespaces: 0,
            elements: 0,
            text: 0,
        }
    }

    /// `start` as it is handed out, or why the part ends before it.
    fn element<'i>(
        &mut self,
        start: x::BytesStart<'i>,
        stays_open: bool,
    ) -> std::result::Result<x::BytesStart<'i>, Reason> {
        self.text = 0;
        let name = start.name().0.len();
        if over(name as u64, self.limits.xml_name) {
            return Err(Reason::XmlName);
        }
        if self.open.len() >= self.limits.xml_depth as usize {
            return Err(Reason::XmlDepth);
        }
        self.elements += 1;
        if over(self.elements, self.limits.part_elements) {
            return Err(Reason::PartElements);
        }
        if !guard::element() {
            return Err(Reason::FileElements);
        }
        let (start, namespaces) = self.attributes(start);
        if stays_open {
            self.names.push_str(start.name().0);
            self.open.push(Open { name, namespaces });
            self.namespaces += namespaces;
        }
        Ok(start)
    }

    /// `start` without the attributes that are over a limit, and the number of
    /// namespaces it declares.
    fn attributes<'i>(&self, start: x::BytesStart<'i>) -> (x::BytesStart<'i>, u64) {
        let limits = &self.limits;
        let mut kept = 0;
        let mut namespaces = 0;
        // Written at the first attribute that is left out.
        let mut shorter: Option<String> = None;
        for (read, attribute) in start.attributes().with_checks(false).enumerate() {
            // The caller meets the same error.
            let Ok(attribute) = attribute else { break };
            let key = attribute.key.0;
            let declares = attribute.key.as_namespace_binding().is_some();
            let reason = if over(kept + 1, limits.xml_attributes) {
                Some(Reason::XmlAttributes)
            } else if over(key.len() as u64, limits.xml_name)
                // The copied code keeps the address with each name in it.
                || declares && over(attribute.value.len() as u64, limits.xml_name)
            {
                Some(Reason::XmlName)
            } else if over(attribute.value.len() as u64, limits.xml_value) {
                Some(Reason::XmlValue)
            } else if declares && over(self.namespaces + namespaces + 1, limits.xml_namespaces) {
                Some(Reason::XmlNamespaces)
            } else {
                None
            };
            if let Some(reason) = reason {
                guard::left_out(reason);
                if shorter.is_none() {
                    let mut tag = start.name().0.to_owned();
                    for attribute in start.attributes().with_checks(false).take(read).flatten() {
                        push(&mut tag, attribute.key.0, &attribute.value);
                    }
                    shorter = Some(tag);
                }
                if reason == Reason::XmlAttributes {
                    break;
                }
            } else {
                kept += 1;
                namespaces += u64::from(declares);
                if let Some(tag) = &mut shorter {
                    push(tag, key, &attribute.value);
                }
            }
        }
        match shorter {
            Some(tag) => {
                let name = start.name().0.len();
                (x::BytesStart::from_content(tag, name), namespaces)
            }
            None => (start, namespaces),
        }
    }

    /// The name of the innermost open element, which ends.
    fn close(&mut self) -> Option<String> {
        self.text = 0;
        let open = self.open.pop()?;
        self.namespaces -= open.namespaces;
        Some(self.names.split_off(self.names.len() - open.name))
    }

    /// How much of a text of `len` bytes is within the limit.
    fn text(&mut self, len: usize) -> usize {
        let Some(limit) = self.limits.xml_text else {
            return len;
        };
        let left = limit.saturating_sub(self.text);
        self.text = self.text.saturating_add(len as u64);
        if len as u64 <= left {
            return len;
        }
        guard::left_out(Reason::XmlText);
        left as usize
    }
}

fn push(tag: &mut String, key: &str, value: &str) {
    let quote = if value.contains('"') { '\'' } else { '"' };
    tag.push(' ');
    tag.push_str(key);
    tag.push('=');
    tag.push(quote);
    tag.push_str(value);
    tag.push(quote);
}

/// `text` up to `len` bytes, less when that is inside a character.
fn cut(text: Cow<'_, str>, len: usize) -> Cow<'_, str> {
    let len = text.floor_char_boundary(len);
    match text {
        Cow::Borrowed(text) => Cow::Borrowed(&text[..len]),
        Cow::Owned(mut text) => {
            text.truncate(len);
            Cow::Owned(text)
        }
    }
}

pub struct Reader<R> {
    plain: ::quick_xml::Reader<R>,
    /// Read instead of `plain`.
    decoded: Option<Box<Decoded>>,
    /// An encoding that is not read, told at the first event.
    refused: Option<Error>,
    bounds: Bounds,
    prices: Option<Prices>,
    /// Where the part was ended for a limit.
    ended: Option<u64>,
}

/// What a caller will hold of a part, charged to the memory budget as it is
/// read: the part ends where the budget does.
#[derive(Clone, Copy)]
pub struct Prices {
    /// Bytes for an element, by its name without prefix and its attributes.
    pub element: fn(&str, u64) -> u64,
    /// Bytes for each byte of the part: tags, texts, comments.
    pub byte: u64,
    /// Bytes for each character of a text.
    pub character: u64,
}

impl Prices {
    fn of(&self, event: &x::Event<'_>) -> u64 {
        let characters = |text: &str| self.character.saturating_mul(text.chars().count() as u64);
        let own = match event {
            x::Event::Start(e) | x::Event::Empty(e) => {
                let attributes = e.attributes().with_checks(false).count();
                (self.element)(e.local_name().into_inner(), attributes as u64)
            }
            x::Event::Text(e) => characters(e),
            x::Event::CData(e) => characters(e),
            x::Event::GeneralRef(_) => self.character,
            _ => 0,
        };
        own.saturating_add(self.byte.saturating_mul(event.len() as u64))
    }
}

impl<R> Reader<R> {
    pub fn config_mut(&mut self) -> &mut Config {
        match &mut self.decoded {
            Some(decoded) => decoded.reader.config_mut(),
            None => self.plain.config_mut(),
        }
    }

    pub const fn decoder(&self) -> Decoder {
        Decoder
    }

    pub fn buffer_position(&self) -> u64 {
        self.ended.unwrap_or_else(|| match &self.decoded {
            Some(decoded) => decoded.position,
            None => self.plain.buffer_position(),
        })
    }
}

impl<'i> Reader<&'i [u8]> {
    pub fn from_reader(part: &'i [u8]) -> Self {
        let (decoded, refused) = match decode(part) {
            Ok(decoded) => (decoded.map(Box::new), None),
            Err(error) => (None, Some(error)),
        };
        Self {
            plain: ::quick_xml::Reader::from_reader(part),
            decoded,
            refused,
            bounds: Bounds::new(),
            prices: None,
            ended: None,
        }
    }

    /// Whatever encoding `text` declares, it is UTF-8.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(text: &'i str) -> Self {
        Self {
            plain: ::quick_xml::Reader::from_str(text),
            decoded: None,
            refused: None,
            bounds: Bounds::new(),
            prices: None,
            ended: None,
        }
    }

    pub fn set_prices(&mut self, prices: Prices) {
        self.prices = Some(prices);
    }

    pub fn read_event(&mut self) -> Result<Event<'i>> {
        if self.ended.is_some() {
            return Ok(self.end());
        }
        if let Some(error) = &self.refused {
            return Err(error.clone());
        }
        loop {
            let before = self.buffer_position();
            let event = match &mut self.decoded {
                Some(decoded) => decoded.next()?,
                None => self.plain.read_event()?,
            };
            let event = match event {
                x::Event::Eof => return Ok(Event::Eof),
                event
                    if !guard::work(1 + event.len() as u64 / 64)
                        || self.prices.is_some_and(|p| !guard::memory(p.of(&event))) =>
                {
                    drop(event);
                    self.ended = Some(before);
                    return Ok(self.end());
                }
                event => event,
            };
            let admitted = match event {
                x::Event::Start(e) => self.bounds.element(e, true).map(x::Event::Start),
                x::Event::Empty(e) => self.bounds.element(e, false).map(x::Event::Empty),
                x::Event::End(e) => {
                    self.bounds.close();
                    Ok(x::Event::End(e))
                }
                x::Event::Text(e) => {
                    let len = self.bounds.text(e.len());
                    if len == 0 && !e.is_empty() {
                        continue;
                    }
                    let text = cut(e.into_inner(), len);
                    Ok(x::Event::Text(x::BytesText::from_escaped(text)))
                }
                x::Event::CData(e) => {
                    let len = self.bounds.text(e.len());
                    let text = cut(e.into_inner(), len);
                    Ok(x::Event::CData(x::BytesCData::new(text)))
                }
                x::Event::GeneralRef(e) => {
                    if self.bounds.text(1) == 0 {
                        continue;
                    }
                    Ok(x::Event::GeneralRef(e))
                }
                other => Ok(other),
            };
            return Ok(match admitted {
                Ok(event) => event.into(),
                Err(reason) => {
                    guard::left_out(reason);
                    self.ended = Some(before);
                    self.end()
                }
            });
        }
    }

    /// The next event of a part that was ended.
    fn end(&mut self) -> Event<'static> {
        match self.bounds.close() {
            Some(name) => Event::End(events::BytesEnd::new(name)),
            None => Event::Eof,
        }
    }

    /// The buffer is not needed: events borrow the part.
    pub fn read_event_into(&mut self, _buffer: &mut Vec<u8>) -> Result<Event<'i>> {
        self.read_event()
    }

    /// Skips to the end tag that matches the start tag `end` just read.
    pub fn read_to_end(&mut self, end: QName<'_>) -> Result<()> {
        let mut depth = 0u64;
        loop {
            match self.read_event()? {
                Event::Start(e) if e.name() == end => depth += 1,
                Event::End(e) if e.name() == end => {
                    if depth == 0 {
                        return Ok(());
                    }
                    depth -= 1;
                }
                Event::Eof => {
                    let end = String::from_utf8_lossy(end.0).into_owned();
                    return Err(Error::IllFormed(
                        ::quick_xml::errors::IllFormedError::MissingEndTag(end),
                    ));
                }
                _ => {}
            }
        }
    }
}

/// A [`Reader`] that keeps the namespaces in scope.
pub struct NsReader<R> {
    reader: Reader<R>,
    scope: ::quick_xml::name::NamespaceResolver,
    /// The last event ended a scope, which stays until the next one is read.
    leaves: bool,
}

impl<R> NsReader<R> {
    fn new(reader: Reader<R>) -> Self {
        let mut scope = ::quick_xml::name::NamespaceResolver::default();
        // `Bounds` holds the limit.
        scope.set_max_namespace_bindings(usize::MAX);
        Self {
            reader,
            scope,
            leaves: false,
        }
    }

    pub fn config_mut(&mut self) -> &mut Config {
        self.reader.config_mut()
    }

    pub const fn decoder(&self) -> Decoder {
        Decoder
    }

    pub fn buffer_position(&self) -> u64 {
        self.reader.buffer_position()
    }

    pub const fn resolver(&self) -> NamespaceResolver<'_> {
        NamespaceResolver(&self.scope)
    }

    pub fn resolver_mut(&mut self) -> name::NamespaceResolverMut<'_> {
        name::NamespaceResolverMut(&mut self.scope)
    }
}

impl<R> std::ops::Deref for NsReader<R> {
    type Target = Reader<R>;

    fn deref(&self) -> &Reader<R> {
        &self.reader
    }
}

impl<R> std::ops::DerefMut for NsReader<R> {
    fn deref_mut(&mut self) -> &mut Reader<R> {
        &mut self.reader
    }
}

impl<'i> NsReader<&'i [u8]> {
    pub fn from_reader(part: &'i [u8]) -> Self {
        Self::new(Reader::from_reader(part))
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(text: &'i str) -> Self {
        Self::new(Reader::from_str(text))
    }

    pub fn read_event(&mut self) -> Result<Event<'i>> {
        if std::mem::take(&mut self.leaves) {
            self.scope.pop();
        }
        let event = self.reader.read_event()?;
        match &event {
            Event::Start(e) => self.scope.push(&e.0)?,
            Event::Empty(e) => {
                self.scope.push(&e.0)?;
                self.leaves = true;
            }
            Event::End(_) => self.leaves = true,
            _ => {}
        }
        Ok(event)
    }

    pub fn read_resolved_event(&mut self) -> Result<(ResolveResult<'_>, Event<'i>)> {
        let event = self.read_event()?;
        Ok(self.resolver().resolve_event(event))
    }

    pub fn read_resolved_event_into(
        &mut self,
        _buffer: &mut Vec<u8>,
    ) -> Result<(ResolveResult<'_>, Event<'i>)> {
        self.read_resolved_event()
    }
}

#[cfg(test)]
mod tests;
