//! Events whose names and contents are bytes, around those of quick-xml 0.42.

use std::borrow::Cow;
use std::ops::Deref;

use ::quick_xml::encoding::EncodingError;
use ::quick_xml::events as x;

use self::attributes::{AttrError, Attribute, Attributes};
use super::Decoder;
use super::name::{LocalName, QName};

/// `bytes` as text. What is not UTF-8 cannot come from a file, whose events are
/// checked: only the caller can make it.
fn text(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

fn bytes(text: Cow<'_, str>) -> Cow<'_, [u8]> {
    match text {
        Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
        Cow::Owned(s) => Cow::Owned(s.into_bytes()),
    }
}

macro_rules! event {
    ($($name:ident),+) => {$(
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name<'a>(pub(super) x::$name<'a>);

        impl $name<'_> {
            pub fn into_owned(self) -> $name<'static> {
                $name(self.0.into_owned())
            }
        }

        impl Deref for $name<'_> {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }
    )+};
}

macro_rules! content {
    ($($name:ident),+) => {$(
        impl<'a> $name<'a> {
            pub fn into_inner(self) -> Cow<'a, [u8]> {
                bytes(self.0.into_inner())
            }

            /// As written, end of lines included.
            pub fn decode(&self) -> Result<Cow<'a, str>, EncodingError> {
                Ok(self.0.clone().into_inner())
            }

            pub fn xml10_content(&self) -> Result<Cow<'a, str>, EncodingError> {
                Ok(self.0.xml10_content())
            }
        }
    )+};
}

event!(
    BytesStart, BytesEnd, BytesText, BytesCData, BytesPI, BytesDecl, BytesRef
);
content!(BytesText, BytesCData, BytesRef);

impl<'a> BytesStart<'a> {
    pub fn new<C: Into<Cow<'a, str>>>(name: C) -> Self {
        Self(x::BytesStart::new(name))
    }

    pub fn to_owned(&self) -> BytesStart<'static> {
        BytesStart(self.0.to_owned())
    }

    pub fn name(&self) -> QName<'_> {
        QName(self.0.name().0.as_bytes())
    }

    pub fn local_name(&self) -> LocalName<'_> {
        self.name().local_name()
    }

    pub fn attributes(&self) -> Attributes<'_> {
        Attributes(self.0.attributes())
    }

    pub fn try_get_attribute<N: AsRef<[u8]>>(
        &self,
        name: N,
    ) -> Result<Option<Attribute<'_>>, AttrError> {
        for attribute in self.attributes().with_checks(false) {
            let attribute = attribute?;
            if attribute.key.0 == name.as_ref() {
                return Ok(Some(attribute));
            }
        }
        Ok(None)
    }

    pub fn push_attribute<'b, A: Into<Attribute<'b>>>(&mut self, attribute: A) {
        let attribute = attribute.into();
        self.0.push_attribute(x::attributes::Attribute {
            key: ::quick_xml::name::QName(&text(attribute.key.0)),
            value: text(&attribute.value),
        });
    }

    pub fn with_attributes<'b, I>(mut self, attributes: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<Attribute<'b>>,
    {
        for attribute in attributes {
            self.push_attribute(attribute);
        }
        self
    }

    pub fn clear_attributes(&mut self) -> &mut Self {
        self.0.clear_attributes();
        self
    }

    pub fn set_name(&mut self, name: &[u8]) -> &mut Self {
        self.0.set_name(&text(name));
        self
    }
}

impl<'a> BytesEnd<'a> {
    pub fn new<C: Into<Cow<'a, str>>>(name: C) -> Self {
        Self(x::BytesEnd::new(name))
    }

    pub fn name(&self) -> QName<'_> {
        QName(self.0.name().0.as_bytes())
    }

    pub fn local_name(&self) -> LocalName<'_> {
        self.name().local_name()
    }
}

impl<'a> BytesText<'a> {
    /// `content` is escaped here.
    pub fn new(content: &'a str) -> Self {
        Self(x::BytesText::new(content))
    }

    pub fn from_escaped<C: Into<Cow<'a, str>>>(content: C) -> Self {
        Self(x::BytesText::from_escaped(content))
    }
}

impl<'a> BytesCData<'a> {
    pub fn new<C: Into<Cow<'a, str>>>(content: C) -> Self {
        Self(x::BytesCData::new(content))
    }
}

impl BytesDecl<'_> {
    pub fn new(
        version: &str,
        encoding: Option<&str>,
        standalone: Option<&str>,
    ) -> BytesDecl<'static> {
        BytesDecl(x::BytesDecl::new(version, encoding, standalone))
    }

    pub fn encoding(&self) -> Option<Result<Cow<'_, [u8]>, AttrError>> {
        self.0.encoding().map(|value| value.map(bytes))
    }
}

impl BytesRef<'_> {
    pub fn is_char_ref(&self) -> bool {
        self.0.is_char_ref()
    }

    pub fn resolve_char_ref(&self) -> Result<Option<char>, super::Error> {
        self.0.resolve_char_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Start(BytesStart<'a>),
    End(BytesEnd<'a>),
    Empty(BytesStart<'a>),
    Text(BytesText<'a>),
    CData(BytesCData<'a>),
    Comment(BytesText<'a>),
    Decl(BytesDecl<'a>),
    PI(BytesPI<'a>),
    DocType(BytesText<'a>),
    GeneralRef(BytesRef<'a>),
    Eof,
}

impl<'a> From<x::Event<'a>> for Event<'a> {
    fn from(event: x::Event<'a>) -> Self {
        match event {
            x::Event::Start(e) => Self::Start(BytesStart(e)),
            x::Event::End(e) => Self::End(BytesEnd(e)),
            x::Event::Empty(e) => Self::Empty(BytesStart(e)),
            x::Event::Text(e) => Self::Text(BytesText(e)),
            x::Event::CData(e) => Self::CData(BytesCData(e)),
            x::Event::Comment(e) => Self::Comment(BytesText(e)),
            x::Event::Decl(e) => Self::Decl(BytesDecl(e)),
            x::Event::PI(e) => Self::PI(BytesPI(e)),
            x::Event::DocType(e) => Self::DocType(BytesText(e)),
            x::Event::GeneralRef(e) => Self::GeneralRef(BytesRef(e)),
            x::Event::Eof => Self::Eof,
        }
    }
}

impl Event<'_> {
    pub fn into_owned(self) -> Event<'static> {
        match self {
            Self::Start(e) => Event::Start(e.into_owned()),
            Self::End(e) => Event::End(e.into_owned()),
            Self::Empty(e) => Event::Empty(e.into_owned()),
            Self::Text(e) => Event::Text(e.into_owned()),
            Self::CData(e) => Event::CData(e.into_owned()),
            Self::Comment(e) => Event::Comment(e.into_owned()),
            Self::Decl(e) => Event::Decl(e.into_owned()),
            Self::PI(e) => Event::PI(e.into_owned()),
            Self::DocType(e) => Event::DocType(e.into_owned()),
            Self::GeneralRef(e) => Event::GeneralRef(e.into_owned()),
            Self::Eof => Event::Eof,
        }
    }
}

pub mod attributes {
    use std::borrow::Cow;

    use ::quick_xml::events::attributes as x;
    pub use ::quick_xml::events::attributes::AttrError;
    use ::quick_xml::{Result, XmlVersion};

    use super::{Decoder, QName, bytes};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Attribute<'a> {
        pub key: QName<'a>,
        pub value: Cow<'a, [u8]>,
    }

    impl<'a> Attribute<'a> {
        /// The value with its references resolved and its white space as XML
        /// has it.
        pub fn normalized_value(&self, version: XmlVersion) -> Result<Cow<'a, str>> {
            let value = match &self.value {
                Cow::Borrowed(value) => Cow::Borrowed(std::str::from_utf8(value)?),
                Cow::Owned(value) => Cow::Owned(std::str::from_utf8(value)?.to_owned()),
            };
            x::Attribute {
                key: ::quick_xml::name::QName(""),
                value,
            }
            .normalized_value(version)
        }

        pub fn decoded_and_normalized_value(
            &self,
            version: XmlVersion,
            _decoder: Decoder,
        ) -> Result<Cow<'a, str>> {
            self.normalized_value(version)
        }

        pub fn decode_and_unescape_value(&self, _decoder: Decoder) -> Result<Cow<'a, str>> {
            self.normalized_value(XmlVersion::Implicit1_0)
        }
    }

    impl<'a> From<(&'a [u8], &'a [u8])> for Attribute<'a> {
        /// The value is written as it is.
        fn from((key, value): (&'a [u8], &'a [u8])) -> Self {
            Self {
                key: QName(key),
                value: Cow::Borrowed(value),
            }
        }
    }

    impl<'a> From<(&'a str, Cow<'a, str>)> for Attribute<'a> {
        /// The value is escaped.
        fn from((key, value): (&'a str, Cow<'a, str>)) -> Self {
            Self {
                key: QName(key.as_bytes()),
                value: bytes(::quick_xml::escape::escape(value)),
            }
        }
    }

    impl<'a> From<(&'a str, &'a str)> for Attribute<'a> {
        /// The value is escaped.
        fn from((key, value): (&'a str, &'a str)) -> Self {
            Self::from((key, Cow::Borrowed(value)))
        }
    }

    #[derive(Clone, Debug)]
    pub struct Attributes<'a>(pub(in super::super) x::Attributes<'a>);

    impl Attributes<'_> {
        /// Whether a name used twice is an error.
        pub fn with_checks(&mut self, check: bool) -> &mut Self {
            self.0.with_checks(check);
            self
        }
    }

    impl<'a> Iterator for Attributes<'a> {
        type Item = std::result::Result<Attribute<'a>, AttrError>;

        fn next(&mut self) -> Option<Self::Item> {
            Some(self.0.next()?.map(|attribute| Attribute {
                key: QName(attribute.key.0.as_bytes()),
                value: bytes(attribute.value),
            }))
        }
    }
}
