// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! XML writer with stable escaping and ordering.

use std::fmt::Write as _;

/// ECMAScript-compatible shortest-round-trip number formatting.
pub fn js_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned();
    }
    let mut buffer = exav_render_ooxml::shim::ryu_js::Buffer::new();
    buffer.format(value).to_owned()
}

/// An ordering-preserving XML writer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XmlWriter {
    output: String,
    open_start_tag: bool,
    elements: Vec<&'static str>,
}

impl XmlWriter {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            output: String::with_capacity(capacity),
            ..Self::default()
        }
    }

    /// Begin an element. Attributes may be appended until content starts.
    pub fn start_element(&mut self, name: &'static str) -> &mut Self {
        self.close_start_tag();
        self.output.push('<');
        self.output.push_str(name);
        self.elements.push(name);
        self.open_start_tag = true;
        self
    }

    /// Append an escaped attribute to the current start tag.
    pub fn attribute(&mut self, name: &'static str, value: &str) -> &mut Self {
        assert!(
            self.open_start_tag,
            "XML attributes must immediately follow start_element"
        );
        self.output.push(' ');
        self.output.push_str(name);
        self.output.push_str("=\"");
        write_escaped(value, &mut self.output);
        self.output.push('"');
        self
    }

    /// Close the current element, using `/>` when it has no content.
    pub fn end_element(&mut self) -> &mut Self {
        let name = self
            .elements
            .pop()
            .expect("end_element requires a matching start_element");
        if self.open_start_tag {
            self.output.push_str("/>");
            self.open_start_tag = false;
        } else {
            self.output.push_str("</");
            self.output.push_str(name);
            self.output.push('>');
        }
        self
    }

    /// Complete the document or fragment and return its exact bytes.
    pub fn finish(mut self) -> String {
        self.close_start_tag();
        assert!(
            self.elements.is_empty(),
            "finish requires every XML element to be closed"
        );
        self.output
    }

    fn close_start_tag(&mut self) {
        if self.open_start_tag {
            self.output.push('>');
            self.open_start_tag = false;
        }
    }
}

fn write_escaped(value: &str, output: &mut String) {
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&apos;"),
            _ => {
                // Writing a char to String is infallible.
                let _ = output.write_char(character);
            }
        }
    }
}

