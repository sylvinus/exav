//! The text of an office document as a reader sees it, taken from what the
//! converters read (`sheets`, `slides`, `docs`), for a scanner or a search:
//! the words, one block to a line, and where a link leads written after its
//! label as `label (target)`. What a reader never sees (a macro, a formula's
//! source, a style) is left out. Nothing is written back out as OOXML first.
//!
//! The text is cut at the cap given, which [`Text::truncated`] says, and is in
//! sections (a sheet, a slide, a page's header), so that a match can say where
//! it is.

use exav_unpack::DEFAULT_MAX_PAGE_LINKS;

/// Characters of a link's label or target kept in [`Text::links`].
const LINK_CHARS: usize = 2048;

/// Links the readers keep open at once ([`Out::begin_link`]).
const OPEN_LINKS: usize = 16;

/// Why a document whose links are nested deeper than the `open` the reader
/// keeps open is not fully scanned.
fn nested_links(open: usize) -> String {
    format!(
        "the document nests more than {open} links one inside another, a fixed bound: the inner \
         ones are not checked"
    )
}

/// Why a document with content nested deeper than the `depth` a reader
/// follows is not fully scanned.
fn nested_content(depth: u32) -> String {
    format!(
        "the document nests tables, shapes or runs more than {depth} levels deep, a fixed bound: \
         what is inside is not read"
    )
}

/// What a text extraction made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Text {
    /// The text, in UTF-8, one block to a line.
    pub text: String,
    /// The cap was reached: the rest of the document is not here. Also set
    /// when a link was left out (past the bound on links, or nested deeper
    /// than the readers keep open); the text is then whole.
    pub truncated: bool,
    /// A link was left out for the bound on links (not for being nested too
    /// deep).
    pub links_cut: bool,
    /// Why the text is not all of the document's, when something other than
    /// the cap and the bound on links cut it: a link nested deeper than the
    /// readers keep open, content nested deeper than a reader follows, a list
    /// longer than the converters' `max_items`, a document of a compound file
    /// that could not be read. `truncated` is set with it.
    pub cut: Option<String>,
    /// Each link whose label is not its target, as `(label, target)`. At most
    /// the bound on links ([`DEFAULT_MAX_PAGE_LINKS`] unless the caller sets one).
    pub links: Vec<(String, String)>,
    /// The parts of the text, in order: a sheet, a slide, a header. Empty
    /// when the document is one block.
    pub sections: Vec<Section>,
}

/// A part of a [`Text`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// What the part is: `sheet "Budget"`, `slide 3`, `footnotes`.
    pub label: String,
    /// Its bytes in [`Text::text`].
    pub range: std::ops::Range<usize>,
}

/// Builds a [`Text`] within a cap.
pub(crate) struct Out {
    text: String,
    cap: usize,
    truncated: bool,
    links: Vec<(String, String)>,
    /// Most links kept in `links`.
    max_links: usize,
    /// A link was left out, for `max_links` or for too many open at once;
    /// the text goes on.
    links_cut: bool,
    /// A link was left out for `max_links`.
    links_over: bool,
    /// How many links a reader keeps open, when one was left out for being
    /// nested deeper.
    nested: Option<usize>,
    /// How deep a reader follows tables, shapes and runs, when content nested
    /// deeper was left out.
    deep: Option<u32>,
    /// What the reader of the document left out for a limit.
    not_read: Option<String>,
    /// Where each open link's label starts, and its target.
    open: Vec<(usize, String)>,
    /// Links begun past the open bound: their ends close nothing.
    left_out: usize,
    sections: Vec<(String, usize)>,
}

impl Out {
    pub(crate) fn new(cap: usize) -> Out {
        Out {
            text: String::new(),
            cap,
            truncated: false,
            links: Vec::new(),
            max_links: DEFAULT_MAX_PAGE_LINKS as usize,
            links_cut: false,
            links_over: false,
            nested: None,
            deep: None,
            not_read: None,
            open: Vec::new(),
            left_out: 0,
            sections: Vec::new(),
        }
    }

    /// Keeps at most `n` links instead of [`DEFAULT_MAX_PAGE_LINKS`].
    pub(crate) fn with_max_links(mut self, n: u64) -> Out {
        self.max_links = usize::try_from(n).unwrap_or(usize::MAX);
        self
    }

    /// What the reader left out of the document before its text was taken: the
    /// text is not whole.
    pub(crate) fn with_left_out(mut self, what: Option<&str>) -> Out {
        self.not_read = what.map(crate::formats::office::common::limits::not_read);
        self
    }

    /// Whether the cap is reached: a reader may stop.
    pub(crate) fn full(&self) -> bool {
        self.truncated
    }

    /// Starts a section. An empty one is dropped when the next starts.
    pub(crate) fn section(&mut self, label: impl Into<String>) {
        self.newline();
        self.sections.push((label.into(), self.text.len()));
    }

    /// Appends text to the current line, its control characters turned into
    /// spaces; a line break in it ends the line.
    pub(crate) fn push(&mut self, s: &str) {
        for c in s.chars() {
            if self.truncated {
                return;
            }
            if self.text.len() + c.len_utf8() > self.cap {
                self.truncated = true;
                return;
            }
            match c {
                '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{2028}' | '\u{2029}' => self.newline(),
                c if c.is_control() && c != '\t' => self.text.push(' '),
                c => self.text.push(c),
            }
        }
    }

    /// Ends the line, unless it is empty.
    pub(crate) fn newline(&mut self) {
        let start = self.text.rfind('\n').map_or(0, |i| i + 1);
        let line = &self.text[start..];
        if line.trim().is_empty() {
            self.text.truncate(start);
        } else if self.text.len() < self.cap {
            self.text.push('\n');
        } else {
            self.truncated = true;
        }
    }

    /// One line: `s` and a line break. Some readers write whole lines, some
    /// push runs: a build with only the others leaves this one unused.
    #[allow(dead_code)]
    pub(crate) fn line(&mut self, s: &str) {
        self.push(s);
        self.newline();
    }

    /// Opens a link to `target`: the text pushed until [`Out::end_link`] is
    /// its label.
    pub(crate) fn begin_link(&mut self, target: &str) {
        if self.open.len() < OPEN_LINKS {
            self.open.push((self.text.len(), target.to_string()));
        } else {
            self.left_out += 1;
            if !target.is_empty() {
                self.links_cut = true;
                self.nested.get_or_insert(OPEN_LINKS);
            }
        }
    }

    /// A link was left out by a reader that keeps its own list of the ones
    /// open, `open` of them at most.
    #[cfg(feature = "office-docs")]
    pub(crate) fn cut_links(&mut self, open: usize) {
        self.links_cut = true;
        self.nested.get_or_insert(open);
    }

    /// Content nested deeper than `depth`, which a reader follows, was left
    /// out; the text goes on.
    #[cfg(feature = "office-docs")]
    pub(crate) fn cut_deep(&mut self, depth: u32) {
        self.deep.get_or_insert(depth);
    }

    /// Closes the last open link: its target follows its label in the text,
    /// `label (target)`, and the pair is kept when they differ. The end of a
    /// link that was left out closes nothing.
    pub(crate) fn end_link(&mut self) {
        if self.left_out > 0 {
            self.left_out -= 1;
            return;
        }
        let Some((start, target)) = self.open.pop() else {
            return;
        };
        let label = self.text.get(start..).unwrap_or("");
        let bare = target.strip_prefix("mailto:").unwrap_or(&target);
        if label == target || label == bare || target.is_empty() {
            return;
        }
        let pair = (
            label.trim().chars().take(LINK_CHARS).collect::<String>(),
            target.chars().take(LINK_CHARS).collect::<String>(),
        );
        if self.links.len() < self.max_links {
            self.links.push(pair);
        } else {
            self.links_cut = true;
            self.links_over = true;
        }
        self.push(" (");
        self.push(&target);
        self.push(")");
    }

    pub(crate) fn finish(mut self) -> Text {
        while !self.open.is_empty() {
            self.end_link();
        }
        self.newline();
        let end = self.text.len();
        let mut sections = Vec::new();
        for (i, (label, start)) in self.sections.iter().enumerate() {
            let to = self.sections.get(i + 1).map_or(end, |s| s.1);
            if *start < to {
                sections.push(Section {
                    label: label.clone(),
                    range: *start..to,
                });
            }
        }
        let truncated =
            self.truncated || self.links_cut || self.deep.is_some() || self.not_read.is_some();
        let cut = self
            .nested
            .map(nested_links)
            .or_else(|| self.deep.map(nested_content))
            .or(self.not_read);
        Text {
            text: self.text,
            truncated,
            links_cut: self.links_over,
            cut,
            links: self.links,
            sections,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_sections_and_links() {
        let mut o = Out::new(1000);
        o.section("sheet \"A\"");
        o.push("one ");
        o.push("two\nthree\r\n");
        o.begin_link("https://example.com/x");
        o.push("here");
        o.end_link();
        o.newline();
        o.begin_link("https://example.com/");
        o.push("https://example.com/");
        o.end_link();
        o.line("");
        o.section("empty");
        o.section("slide 2");
        o.line("end");
        let t = o.finish();
        assert_eq!(
            t.text,
            "one two\nthree\nhere (https://example.com/x)\nhttps://example.com/\nend\n"
        );
        assert_eq!(
            t.links,
            [("here".to_string(), "https://example.com/x".to_string())]
        );
        let labels: Vec<_> = t.sections.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["sheet \"A\"", "slide 2"]);
        assert_eq!(&t.text[t.sections[1].range.clone()], "end\n");
        assert!(!t.truncated);
    }

    #[test]
    fn a_link_past_the_bound_is_left_out_and_the_text_says_it_was_cut() {
        const MAX: u64 = 5;
        let mut o = Out::new(1 << 20).with_max_links(MAX);
        for i in 0..=MAX {
            o.begin_link(&format!("https://t.test/{i}"));
            o.push("x");
            o.end_link();
            o.newline();
        }
        let t = o.finish();
        assert_eq!(t.links.len(), MAX as usize);
        assert!(t.truncated && t.links_cut);
        // The text itself is whole.
        assert!(t.text.ends_with(&format!("x (https://t.test/{MAX})\n")));
    }

    #[test]
    fn a_link_nested_past_the_open_bound_is_left_out_and_the_text_says_it_was_cut() {
        let mut o = Out::new(1 << 10);
        for i in 0..17 {
            o.begin_link(&format!("https://t.test/{i}"));
            o.push("x");
        }
        let t = o.finish();
        assert_eq!(t.links.len(), 16);
        // Nested too deep, not past the bound on links.
        assert!(t.truncated && !t.links_cut);
        assert_eq!(
            t.cut.as_deref(),
            Some(
                "the document nests more than 16 links one inside another, a fixed bound: the \
                 inner ones are not checked"
            )
        );
        // Past the bound on links is another cause, with its own reason.
        let mut o = Out::new(1 << 10).with_max_links(1);
        for i in 0..2 {
            o.begin_link(&format!("https://t.test/{i}"));
            o.push("x");
            o.end_link();
        }
        let t = o.finish();
        assert!(t.links_cut && t.cut.is_none());
    }

    #[test]
    fn the_end_of_a_link_left_out_closes_no_other_link() {
        let mut o = Out::new(1 << 10);
        for i in 0..16 {
            o.begin_link(&format!("t{i}"));
            o.push("x");
        }
        o.begin_link("left-out");
        o.push("z");
        o.end_link();
        o.push("w");
        let t = o.finish();
        assert_eq!(t.links.len(), 16);
        assert_eq!(t.links[0], ("xzw".to_string(), "t15".to_string()));
        assert!(t.truncated);
    }

    #[test]
    fn the_cap_cuts_the_text_and_says_so() {
        let mut o = Out::new(10);
        o.line("abcdef");
        o.line("ghijkl");
        o.line("more");
        assert!(o.full());
        let t = o.finish();
        assert!(t.text.len() <= 10);
        assert!(t.truncated);
    }

    #[test]
    fn control_characters_are_spaces_and_a_mailto_label_is_its_address() {
        let mut o = Out::new(100);
        o.push("a\u{1}b");
        o.newline();
        o.begin_link("mailto:x@y.test");
        o.push("x@y.test");
        o.end_link();
        let t = o.finish();
        assert_eq!(t.text, "a b\nx@y.test\n");
        assert!(t.links.is_empty());
    }
}
