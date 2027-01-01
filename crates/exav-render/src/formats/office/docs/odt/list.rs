//! List styles as numbering definitions.

use super::{Odt, props};
use crate::formats::office::common::odf::{self, ListDef};
use crate::formats::office::docs::cost::{LIST_BYTES, num_bytes};
use crate::formats::office::docs::model::*;

fn num_fmt(f: &str) -> &'static str {
    match f {
        "1" => "decimal",
        "a" => "lowerLetter",
        "A" => "upperLetter",
        "i" => "lowerRoman",
        "I" => "upperRoman",
        "" => "none",
        _ => "decimal",
    }
}

/// A bullet written in a private-use code point of a symbol font.
fn bullet_char(c: char) -> String {
    match c {
        '\u{E000}'..='\u{F8FF}' => "\u{2022}".to_string(),
        c => c.to_string(),
    }
}

impl Odt<'_> {
    fn list_def(&self, name: &str) -> Option<ListDef> {
        let (s, k) = (&self.cs, &self.ms);
        s.list_names
            .get(name)
            .map(|i| s.lists[*i].clone())
            .or_else(|| k.list_names.get(name).map(|i| k.lists[*i].clone()))
    }

    fn abstract_of(&mut self, style: &str) -> Option<u32> {
        if let Some(i) = self.abstracts.get(style) {
            return Some(*i);
        }
        let def = self.list_def(style)?;
        let mut levels: Vec<Level> = vec![];
        for lvl in 1..=9usize {
            let l = def
                .levels
                .iter()
                .rev()
                .find(|(n, _)| *n == lvl)
                .map(|x| &x.1);
            levels.push(match l {
                Some(x) => self.level_of(x, lvl),
                None => Level {
                    fmt: "none",
                    ..Level::default()
                },
            });
        }
        // Past the memory limit the list is not numbered, and the conversion
        // ends at the next charge.
        self.b.alloc(LIST_BYTES).ok()?;
        let id = self.doc.numbering.abstracts.len() as u32;
        self.doc.numbering.abstracts.push(AbstractNum {
            id,
            multi_level: true,
            levels,
        });
        self.abstracts.insert(style.to_string(), id);
        Some(id)
    }

    fn level_of(&self, x: &odf::ListLevel, lvl: usize) -> Level {
        let mut l = Level {
            start: x
                .attr("text:start-value")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1),
            ..Level::default()
        };
        let prefix = x.attr("style:num-prefix").unwrap_or("");
        let suffix = x.attr("style:num-suffix").unwrap_or("");
        match x.kind {
            "number" => {
                l.fmt = num_fmt(x.attr("style:num-format").unwrap_or("1"));
                let show = x
                    .attr("text:display-levels")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(1)
                    .clamp(1, lvl);
                let mut t = String::from(prefix);
                if l.fmt != "none" {
                    for k in (lvl - show + 1)..=lvl {
                        if k > lvl - show + 1 {
                            t.push('.');
                        }
                        t.push_str(&format!("%{k}"));
                    }
                    t.push_str(suffix);
                } else {
                    t.clear();
                }
                l.text = t;
                l.legal = false;
            }
            "bullet" => {
                l.fmt = "bullet";
                l.text = x
                    .attr("text:bullet-char")
                    .and_then(|s| s.chars().next())
                    .map(bullet_char)
                    .unwrap_or_else(|| "\u{2022}".into());
            }
            "image" => {
                l.fmt = "bullet";
                l.text = "\u{2022}".into();
            }
            _ => l.fmt = "none",
        }
        // Where the label and the text sit.
        let p = &x.props;
        let (left, hanging, tab, suff);
        if p.get("label-alignment/fo:margin-left").is_some()
            || p.get("label-alignment/text:label-followed-by").is_some()
        {
            left = p.twips("label-alignment/fo:margin-left").unwrap_or(0);
            let indent = p.twips("label-alignment/fo:text-indent").unwrap_or(0);
            hanging = -indent;
            suff = match p.get("label-alignment/text:label-followed-by") {
                Some("space") => "space",
                Some("nothing") => "nothing",
                _ => "tab",
            };
            tab = p.twips("label-alignment/text:list-tab-stop-position");
        } else {
            let before = p.twips("list-level/text:space-before").unwrap_or(0);
            let width = p.twips("list-level/text:min-label-width").unwrap_or(0);
            left = before + width;
            hanging = width;
            tab = None;
            suff = "tab";
        }
        l.suff = suff;
        l.ppr.ind_left = Some(left);
        if hanging > 0 {
            l.ppr.ind_hanging = Some(hanging);
        } else if hanging < 0 {
            l.ppr.ind_first_line = Some(-hanging);
        } else {
            l.ppr.ind_first_line = Some(0);
        }
        if let Some(t) = tab.filter(|t| *t > left) {
            l.ppr.tabs.push(Tab {
                pos: t,
                kind: TabKind::Left,
                leader: TabLeader::None,
            });
        }
        // The label's own character formatting.
        let mut rpr = props::run_props(p, &self.cs, 24);
        if rpr
            .fonts
            .ascii
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("OpenSymbol"))
        {
            rpr.fonts = Fonts::default();
        }
        l.rpr = rpr;
        if x.kind == "bullet" {
            // The text style of a bullet is its own; keep colour and size only.
            l.rpr.fonts = Fonts::default();
        }
        l
    }

    /// The instance of list style `style` for a list that starts here.
    pub(crate) fn list_num(&mut self, style: &str, continue_: bool, restart: bool) -> Option<u32> {
        let abs = self.abstract_of(style)?;
        if (continue_ || restart)
            && let Some(n) = self.last_num.get(style)
            && !restart
        {
            return Some(*n);
        }
        let id = self.doc.numbering.nums.len() as u32 + 1;
        let seen = self.last_num.contains_key(style);
        let mut overrides = vec![];
        if seen {
            // A list that does not continue starts again at its first number.
            let starts: Vec<i64> = self.doc.numbering.abstracts[abs as usize]
                .levels
                .iter()
                .map(|l| l.start)
                .collect();
            for (lvl, s) in starts.into_iter().enumerate() {
                overrides.push((lvl as u32, Some(s), None));
            }
        }
        self.b.alloc(num_bytes(&overrides)).ok()?;
        self.doc.numbering.nums.push(Num {
            id,
            abstract_id: abs,
            overrides,
        });
        self.last_num.insert(style.to_string(), id);
        Some(id)
    }

    /// An instance of the list `num`, of list style `style`, that numbers
    /// `level` from `start`: for an item that restarts it.
    pub(crate) fn list_restart(
        &mut self,
        style: &str,
        num: u32,
        level: u32,
        start: u32,
    ) -> Option<u32> {
        let abstract_id = self
            .doc
            .numbering
            .nums
            .get(num.checked_sub(1)? as usize)?
            .abstract_id;
        let overrides = vec![(level.min(8), Some(i64::from(start)), None)];
        self.b.alloc(num_bytes(&overrides)).ok()?;
        let id = self.doc.numbering.nums.len() as u32 + 1;
        self.doc.numbering.nums.push(Num {
            id,
            abstract_id,
            overrides,
        });
        // A list that continues goes on from here.
        if let Some(last) = self.last_num.get_mut(style)
            && *last == num
        {
            *last = id;
        }
        Some(id)
    }

    /// The numbering of headings, when the outline style numbers any level.
    pub(crate) fn outline_num_id(&mut self) -> Option<u32> {
        if self.outline_num.is_none() {
            let numbered = self.cs.list_names.get("<outline>").is_some_and(|i| {
                self.cs.lists[*i].levels.iter().any(|(_, l)| {
                    l.kind == "number" && !l.attr("style:num-format").unwrap_or("").is_empty()
                })
            });
            self.outline_num = Some(if numbered {
                self.list_num("<outline>", true, false).unwrap_or(0)
            } else {
                0
            });
        }
        self.outline_num.filter(|n| *n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_bullets() {
        assert_eq!(num_fmt("a"), "lowerLetter");
        assert_eq!(num_fmt(""), "none");
        assert_eq!(bullet_char('\u{E00A}'), "\u{2022}");
        assert_eq!(bullet_char('-'), "-");
    }

    /// The two places a list level writes its indents: one is negated, the other
    /// is a sum.
    #[test]
    fn a_list_indent_of_any_size_is_read() {
        use crate::formats::office::docs::limits::{Budget, Limits};
        for level in [
            r#"<style:list-level-properties text:list-level-position-and-space-mode="label-alignment"><style:list-level-label-alignment text:label-followed-by="listtab" fo:margin-left="1in" fo:text-indent="-99999999999in"/></style:list-level-properties>"#,
            r#"<style:list-level-properties text:space-before="99999999999in" text:min-label-width="99999999999in"/>"#,
        ] {
            let fodt = format!(
                r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:mimetype="application/vnd.oasis.opendocument.text"><office:automatic-styles><text:list-style style:name="L"><text:list-level-style-number text:level="1" style:num-format="1">{level}</text:list-level-style-number></text:list-style></office:automatic-styles><office:body><office:text><text:list text:style-name="L"><text:list-item><text:p>x</text:p></text:list-item></text:list></office:text></office:body></office:document>"#
            );
            let mut b = Budget::new(Limits::default());
            let doc = super::super::read_fodt(fodt.as_bytes(), &mut b).unwrap();
            let first = &doc.numbering.abstracts[0].levels[0];
            assert!(first.ppr.ind_hanging.is_some_and(|h| h > 1440), "{level}");
        }
    }

    /// Each list style a list uses is nine levels in the model, and each list
    /// that starts again its overrides: both are counted in the memory.
    #[test]
    fn list_definitions_are_counted_in_the_memory() {
        use crate::formats::office::docs::limits::{Budget, Limits};
        let n = 2000;
        let mut styles = String::new();
        let mut body = String::new();
        for i in 0..n {
            styles += &format!(r#"<text:list-style style:name="L{i}"/>"#);
            body += &format!(
                r#"<text:list text:style-name="L{i}"><text:list-item><text:p>x</text:p></text:list-item></text:list>"#
            );
        }
        let fodt = format!(
            r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:mimetype="application/vnd.oasis.opendocument.text"><office:automatic-styles>{styles}</office:automatic-styles><office:body><office:text>{body}</office:text></office:body></office:document>"#
        );
        let mut b = Budget::new(Limits::default());
        let doc = super::super::read_fodt(fodt.as_bytes(), &mut b).unwrap();
        assert_eq!(doc.numbering.abstracts.len(), n);
        assert!(b.used() >= n as u64 * LIST_BYTES, "{}", b.used());
    }
}
