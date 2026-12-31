//! The writer: events back to text, without indentation.

use std::io::{self, Write};

use super::events::attributes::Attribute;
use super::events::{BytesEnd, BytesStart, BytesText, Event};

#[derive(Clone, Debug)]
pub struct Writer<W>(W);

impl<W> Writer<W> {
    pub const fn new(inner: W) -> Self {
        Self(inner)
    }

    pub fn into_inner(self) -> W {
        self.0
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.0
    }

    pub const fn get_ref(&self) -> &W {
        &self.0
    }

    pub fn create_element<'a>(&'a mut self, name: &'a str) -> ElementWriter<'a, W> {
        ElementWriter {
            writer: self,
            start: BytesStart::new(name),
        }
    }
}

impl<W: Write> Writer<W> {
    pub fn write_event(&mut self, event: Event<'_>) -> io::Result<()> {
        let (open, content, close): (&[u8], &[u8], &[u8]) = match &event {
            Event::Start(e) => (b"<", e, b">"),
            Event::End(e) => (b"</", e, b">"),
            Event::Empty(e) => (b"<", e, b"/>"),
            Event::Text(e) => (b"", e, b""),
            Event::CData(e) => (b"<![CDATA[", e, b"]]>"),
            Event::Comment(e) => (b"<!--", e, b"-->"),
            Event::Decl(e) => (b"<?", e, b"?>"),
            Event::PI(e) => (b"<?", e, b"?>"),
            Event::DocType(e) => (b"<!DOCTYPE ", e, b">"),
            Event::GeneralRef(e) => (b"&", e, b";"),
            Event::Eof => return Ok(()),
        };
        self.0.write_all(open)?;
        self.0.write_all(content)?;
        self.0.write_all(close)
    }
}

pub struct ElementWriter<'a, W> {
    writer: &'a mut Writer<W>,
    start: BytesStart<'a>,
}

impl<'a, W> ElementWriter<'a, W> {
    pub fn with_attribute<'b, I: Into<Attribute<'b>>>(mut self, attribute: I) -> Self {
        self.start.push_attribute(attribute);
        self
    }

    pub fn with_attributes<'b, I>(mut self, attributes: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<Attribute<'b>>,
    {
        self.start = self.start.with_attributes(attributes);
        self
    }
}

impl<'a, W: Write> ElementWriter<'a, W> {
    pub fn write_empty(self) -> io::Result<&'a mut Writer<W>> {
        self.writer.write_event(Event::Empty(self.start))?;
        Ok(self.writer)
    }

    pub fn write_text_content(self, text: BytesText<'_>) -> io::Result<&'a mut Writer<W>> {
        self.write_inner_content(|writer| writer.write_event(Event::Text(text)))
    }

    pub fn write_inner_content<F>(self, content: F) -> io::Result<&'a mut Writer<W>>
    where
        F: FnOnce(&mut Writer<W>) -> io::Result<()>,
    {
        let name = String::from_utf8_lossy(self.start.name().0).into_owned();
        self.writer.write_event(Event::Start(self.start))?;
        content(self.writer)?;
        self.writer.write_event(Event::End(BytesEnd::new(name)))?;
        Ok(self.writer)
    }
}
