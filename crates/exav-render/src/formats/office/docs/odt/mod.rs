//! OpenDocument text (ODT, OTT, FODT) to the document model.

mod frame;
mod list;
mod props;
mod table;
mod text;

use crate::formats::office::common::key::Key;
use crate::formats::office::common::odf::{self, Attrs, Props, Styles};
use crate::formats::office::common::package::Zip;
use crate::formats::office::common::xml::{self, Node};
use crate::formats::office::docs::error::{Error, Result};
use crate::formats::office::docs::limits::Budget;
use crate::formats::office::docs::model::*;
use std::collections::{HashMap, HashSet};

#[cfg(test)]
thread_local! {
    /// The master pages read on this thread, for the tests that count them.
    static MASTERS_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The style ids found taken on this thread.
    static ID_TRIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Scope {
    Content,
    Master,
}

/// A style used on a paragraph or run: the named style it refers to and
/// the properties it adds.
#[derive(Clone, Debug, Default)]
pub(crate) struct Applied {
    pub style: Option<String>,
    pub rpr: RunProps,
    pub master: Option<String>,
    pub list_style: Option<String>,
    pub tabs: Vec<(String, String, Attrs)>,
    pub props: Props,
    pub break_after: bool,
}

pub(crate) struct Odt<'a> {
    pub b: &'a mut Budget,
    pub doc: Document,
    pub zip: Option<Zip<'a>>,
    pub cs: Styles,
    pub ms: Styles,
    pub styles_root: &'a Node,
    pub scope: Scope,
    ids: HashMap<(String, String), String>,
    used_ids: HashSet<String>,
    /// The number the next style whose id is taken gets, by the id's text.
    next_id: HashMap<String, u32>,
    applied: HashMap<(Scope, String, String), Applied>,
    pub abstracts: HashMap<String, u32>,
    pub last_num: HashMap<String, u32>,
    pub list_ids: HashMap<String, (String, u32)>,
    pub outline_num: Option<u32>,
    pub next_bookmark: u32,
    pub bookmark_open: HashMap<String, u32>,
    pub annotation_ends: HashSet<String>,
    pub annotation_ids: HashMap<String, u32>,
    pub cur_master: String,
    /// The master pages of the styles, in order.
    masters: Vec<&'a Node>,
    /// The first master page of each name, by its place in `masters`.
    master_at: HashMap<Key<&'a str>, usize>,
    /// The section each master page gave when it was read, by its place in
    /// `masters`, for those read.
    master_read: HashMap<usize, Section>,
    pub pending_break: bool,
    pub depth: u32,
    pub image_cache: HashMap<String, Option<usize>>,
    pub even_odd: bool,
    pub in_header: bool,
    /// Notes the one being read is inside of.
    pub note_level: u32,
}

pub(crate) fn read_odt(mut zip: Zip<'_>, budget: &mut Budget) -> Result<Document> {
    let max = budget.limits.max_part;
    if let Some(m) = zip.read("mimetype", 256)? {
        let m = String::from_utf8_lossy(&m);
        if !m
            .trim()
            .starts_with("application/vnd.oasis.opendocument.text")
        {
            return Err(Error::NotFormat(format!("mimetype {}", m.trim())));
        }
    }
    let content = zip
        .read("content.xml", max)?
        .ok_or_else(|| Error::NotFormat("no content.xml".into()))?;
    budget.alloc(content.len() as u64)?;
    let styles = zip.read("styles.xml", max)?.unwrap_or_default();
    budget.alloc(styles.len() as u64)?;
    if zip.names().iter().any(|n| n == "META-INF/manifest.xml")
        && let Some(m) = zip.read("META-INF/manifest.xml", 1 << 22)?
        && find(&m, b"manifest:encryption-data")
    {
        return Err(Error::Encrypted);
    }
    let content = xml::parse(&content, &mut budget.tree())?;
    let styles = if styles.is_empty() {
        Node::default()
    } else {
        xml::parse(&styles, &mut budget.tree())?
    };
    convert(&styles, &content, Some(zip), budget)
}

pub(crate) fn read_fodt(input: &[u8], budget: &mut Budget) -> Result<Document> {
    let root = xml::parse(input, &mut budget.tree())?;
    if root.name != "office:document" {
        return Err(Error::NotFormat(format!("root element {}", root.name)));
    }
    if let Some(m) = root.attr("office:mimetype")
        && !m.starts_with("application/vnd.oasis.opendocument.text")
    {
        return Err(Error::NotFormat(format!("mimetype {m}")));
    }
    // The one tree plays both parts: its styles and its content.
    convert(&root, &root, None, budget)
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn convert(
    styles_root: &Node,
    content_root: &Node,
    zip: Option<Zip<'_>>,
    budget: &mut Budget,
) -> Result<Document> {
    let mut o = Odt {
        b: budget,
        doc: Document::default(),
        zip,
        cs: Styles::default(),
        ms: Styles::default(),
        styles_root,
        scope: Scope::Content,
        ids: HashMap::new(),
        used_ids: HashSet::new(),
        next_id: HashMap::new(),
        applied: HashMap::new(),
        abstracts: HashMap::new(),
        last_num: HashMap::new(),
        list_ids: HashMap::new(),
        outline_num: None,
        next_bookmark: 1,
        bookmark_open: HashMap::new(),
        annotation_ends: HashSet::new(),
        annotation_ids: HashMap::new(),
        cur_master: String::new(),
        masters: vec![],
        master_at: HashMap::new(),
        master_read: HashMap::new(),
        pending_break: false,
        depth: 0,
        image_cache: HashMap::new(),
        even_odd: false,
        in_header: false,
        note_level: 0,
    };
    o.load(styles_root, content_root);
    o.index_masters();
    o.build_styles();
    let body = content_root
        .child("office:body")
        .and_then(|b| b.child("office:text"))
        .ok_or_else(|| Error::NotFormat("no text body".into()))?;
    o.collect_annotation_ends(body);
    o.body(body)?;
    o.charge_styles()?;
    o.doc.settings.even_and_odd_headers = o.even_odd;
    Ok(o.doc)
}

/// ODF names write special characters as `_20_` (their hex code).
pub(crate) fn decode_name(n: &str) -> String {
    let mut out = String::new();
    let b = n.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'_'
            && let Some(end) = n[i + 1..].find('_')
        {
            let hex = &n[i + 1..i + 1 + end];
            if (2..=6).contains(&hex.len())
                && let Some(c) = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
            {
                out.push(c);
                i += end + 2;
                continue;
            }
        }
        let ch = n[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

impl<'a> Odt<'a> {
    fn load(&mut self, styles_root: &Node, content_root: &Node) {
        let mut named = vec![];
        for n in styles_root.nodes() {
            match n.name.as_str() {
                "office:font-face-decls" | "office:styles" => named.push((n, false)),
                "office:automatic-styles" => {}
                _ => {}
            }
        }
        for (n, a) in &named {
            self.cs.add(n, *a);
            self.ms.add(n, *a);
        }
        if let Some(a) = styles_root.child("office:automatic-styles") {
            self.ms.add(a, true);
            // Page layouts live in the styles part and are used through it.
            self.cs.add(a, true);
        }
        if let Some(f) = content_root.child("office:font-face-decls") {
            self.cs.add(f, false);
        }
        if let Some(a) = content_root.child("office:automatic-styles") {
            self.cs.add(a, true);
        }
        // Outline numbering.
        if let Some(os) = styles_root
            .child("office:styles")
            .and_then(|s| s.child("text:outline-style"))
        {
            let i = self.cs.list(os);
            self.cs.list_names.insert("<outline>".into(), i);
        }
    }

    pub(crate) fn styles(&self) -> &Styles {
        match self.scope {
            Scope::Content => &self.cs,
            Scope::Master => &self.ms,
        }
    }

    fn style_id(&mut self, family: &str, name: &str) -> String {
        if let Some(i) = self.ids.get(&(family.to_string(), name.to_string())) {
            return i.clone();
        }
        let decoded = decode_name(name);
        let base: String = if decoded == "Standard" && family == "paragraph" {
            "Standard".into()
        } else {
            decoded.chars().filter(|c| c.is_alphanumeric()).collect()
        };
        let base = if base.is_empty() {
            "Style".to_string()
        } else if base.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            format!("S{base}")
        } else {
            base
        };
        let mut id = if family == "text" {
            format!("{base}Char")
        } else {
            base.clone()
        };
        while !self.used_ids.insert(id.clone()) {
            #[cfg(test)]
            ID_TRIES.with(|c| c.set(c.get() + 1));
            let k = self.next_id.entry(base.clone()).or_insert(2);
            id = format!("{base}{k}");
            *k += 1;
        }
        self.ids
            .insert((family.to_string(), name.to_string()), id.clone());
        id
    }

    /// The named style a style resolves to, with the properties of the
    /// automatic styles on the way.
    pub(crate) fn apply(&mut self, family: &str, name: &str) -> Applied {
        let key = (self.scope, family.to_string(), name.to_string());
        if let Some(a) = self.applied.get(&key) {
            return a.clone();
        }
        let mut chain: Vec<String> = vec![];
        let mut cur = Some(name.to_string());
        let mut named: Option<String> = None;
        while let Some(n) = cur.take() {
            // An automatic style met again (its own parent) ends the chain.
            if chain.len() > 32 || chain.contains(&n) {
                break;
            }
            let Some(def) = self.styles().get(family, &n) else {
                break;
            };
            if def.automatic {
                chain.push(n.clone());
                cur = def.parent.clone();
            } else {
                named = Some(n);
                break;
            }
        }
        let mut a = Applied::default();
        let mut props = Props::default();
        let mut tabs = vec![];
        let mut master = None;
        let mut list_style = None;
        for n in chain.iter().rev() {
            let Some(def) = self.styles().get(family, n) else {
                continue;
            };
            props.overlay(&def.props);
            tabs.extend(
                def.children
                    .iter()
                    .filter(|c| c.1 == "style:tab-stop")
                    .cloned(),
            );
            if let Some(m) = def.attr("style:master-page-name") {
                master = Some(m.to_string());
            }
            if let Some(l) = def.attr("style:list-style-name") {
                list_style = Some(l.to_string());
            }
        }
        // A named style can carry a master page or a list too.
        if let Some(n) = &named {
            let mut cur = Some(n.clone());
            let mut depth = 0;
            while let Some(c) = cur.take() {
                depth += 1;
                if depth > 32 {
                    break;
                }
                let Some(def) = self.styles().get(family, &c) else {
                    break;
                };
                if list_style.is_none() {
                    list_style = def.attr("style:list-style-name").map(str::to_string);
                }
                if master.is_none() {
                    master = def.attr("style:master-page-name").map(str::to_string);
                }
                cur = def.parent.clone();
            }
        }
        let base = self.base_size(family, named.as_deref());
        a.style = named.map(|n| self.style_id(family, &n));
        a.master = master.filter(|m| !m.is_empty());
        a.list_style = list_style.filter(|l| !l.is_empty());
        a.break_after = props.get("paragraph/fo:break-after") == Some("page");
        let rpr = props::run_props(&props, self.styles(), base);
        a.rpr = rpr;
        a.tabs = tabs;
        a.props = props;
        self.applied.insert(key, a.clone());
        // Over the limit, the budget refuses what comes next, and the end of
        // the conversion asks again.
        let _ = self.charge_styles();
        a
    }

    /// Charges the memory the resolved styles took to the budget.
    fn charge_styles(&mut self) -> Result<()> {
        self.b.alloc(self.cs.take_charge() + self.ms.take_charge())
    }

    /// The font size (half points) the percentages of a style refer to: the
    /// size of its parent (the default style when it has none).
    fn base_size(&self, family: &str, parent: Option<&str>) -> u32 {
        let p = self.styles().resolve(family, parent);
        p.pt("text/fo:font-size")
            .map(|v| (v * 2.0) as u32)
            .filter(|v| *v > 0)
            .unwrap_or(24)
    }

    fn build_styles(&mut self) {
        // Defaults.
        let dflt = self
            .cs
            .defaults
            .get("paragraph")
            .cloned()
            .unwrap_or_default();
        let dp = Props::from(dflt);
        let mut rpr = props::run_props(&dp, &self.cs, 24);
        if rpr.size.is_none() {
            rpr.size = Some(24);
            rpr.size_cs = Some(24);
        }
        self.doc.defaults_run = rpr;
        self.doc.defaults_para = props::para_props(&dp, false);
        if let Some(t) = dp.twips("paragraph/style:tab-stop-distance")
            && t > 0
        {
            self.doc.settings.default_tab_stop = Some(t);
        }
        // Named styles.
        let order = self.cs.order.clone();
        let mut out = vec![];
        for (family, name) in order {
            if family != "paragraph" && family != "text" {
                continue;
            }
            let Some(def) = self.cs.get(&family, &name) else {
                continue;
            };
            if def.automatic {
                continue;
            }
            let def_attrs = def.attrs.clone();
            let parent = def.parent.clone();
            let next = def.next.clone();
            let children = def.children.clone();
            let mut raw = def.props.clone();
            let id = self.style_id(&family, &name);
            // Named styles keep raw properties and the consumer inherits
            // through `based_on`; a percentage margin is the one value that
            // needs the parent's, so it is written as a length here.
            if family == "paragraph" {
                let own = Props::from(raw.clone());
                let resolved = self.cs.resolve(&family, Some(&name));
                for side in ["left", "right", "top", "bottom"] {
                    let key = format!("paragraph/fo:margin-{side}");
                    if own
                        .margin("paragraph", side)
                        .and_then(odf::percent)
                        .is_some()
                        && let Some(v) = resolved.get(&key).filter(|v| odf::percent(v).is_none())
                    {
                        raw.push((key, v.to_string()));
                    }
                }
            }
            let props = Props::from(raw);
            let display = def_attrs
                .iter()
                .find(|a| a.0 == "style:display-name")
                .map(|a| a.1.clone())
                .unwrap_or_else(|| decode_name(&name));
            let kind = if family == "paragraph" {
                StyleKind::Paragraph
            } else {
                StyleKind::Character
            };
            let heading = display
                .strip_prefix("Heading ")
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| (1..=9).contains(n));
            let mut st = Style::new(
                &id,
                &match heading {
                    Some(n) => format!("heading {n}"),
                    None => display.clone(),
                },
                kind,
            );
            let base = self.base_size(&family, parent.as_deref());
            st.based_on = parent.map(|p| self.style_id(&family, &p));
            st.next = next.map(|p| self.style_id(&family, &p));
            st.rpr = props::run_props(&props, &self.cs, base);
            if kind == StyleKind::Paragraph {
                st.ppr = props::para_props(&props, false);
                let left = props
                    .margin("paragraph", "left")
                    .and_then(crate::formats::office::common::odf::twips)
                    .unwrap_or(0);
                st.ppr.tabs = props::tabs(&children, left);
                if let Some(l) = def_attrs
                    .iter()
                    .find(|a| a.0 == "style:default-outline-level")
                    .and_then(|a| a.1.parse::<u32>().ok())
                {
                    st.ppr.outline_level = Some(l.saturating_sub(1).min(9));
                }
                if let Some(h) = heading {
                    st.ppr.outline_level = Some(h - 1);
                    st.q_format = true;
                }
                if display == "Standard" {
                    st.q_format = true;
                }
                // A heading's list style (outline numbering) goes with it.
                if let Some(ls) = def_attrs
                    .iter()
                    .find(|a| a.0 == "style:list-style-name")
                    .map(|a| a.1.clone())
                    .filter(|l| !l.is_empty())
                    && let Some(nid) = self.list_num(&ls, true, false)
                {
                    st.ppr.num_id = Some(nid);
                    st.ppr.num_level = heading.map(|h| h - 1);
                }
            }
            out.push(st);
        }
        self.doc.styles = out;
    }

    // ---- pages and sections ----

    fn collect_annotation_ends(&mut self, n: &Node) {
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if x.name == "office:annotation-end"
                && let Some(name) = x.attr("office:name")
            {
                self.annotation_ends.insert(name.to_string());
            }
            stack.extend(x.nodes());
        }
    }

    /// Lists the master pages and where each name first is.
    fn index_masters(&mut self) {
        let root: &'a Node = self.styles_root;
        self.masters = root
            .child("office:master-styles")
            .map(|m| m.all("style:master-page").collect())
            .unwrap_or_default();
        for (i, m) in self.masters.iter().enumerate() {
            if let Some(name) = m.attr("style:name") {
                self.master_at.entry(Key::new(name)).or_insert(i);
            }
        }
    }

    fn default_master(&self) -> String {
        let named = self
            .master_at
            .get(&Key::new("Standard"))
            .and_then(|&i| self.masters[i].attr("style:name"));
        named
            .or_else(|| self.masters.first().and_then(|m| m.attr("style:name")))
            .unwrap_or("Standard")
            .to_string()
    }

    /// The section a master page defines. A master page is read once, for the
    /// first section that uses it. A later section that uses it is a copy of
    /// that section: it shares the notes, comments, bookmarks and list
    /// instances the read made, and counts against the limits as the blocks of
    /// its headers and footers.
    fn section_of(&mut self, master: &str) -> Result<Section> {
        let at = self
            .master_at
            .get(&Key::new(master))
            .copied()
            .or_else(|| (!self.masters.is_empty()).then_some(0));
        let Some(at) = at else {
            return Ok(Section {
                width: 11906,
                height: 16838,
                ..Section::default()
            });
        };
        if let Some(s) = self.master_read.get(&at) {
            for hf in [&s.headers, &s.footers] {
                for blocks in [&hf.default, &hf.even, &hf.first].into_iter().flatten() {
                    self.b.copied(blocks)?;
                }
            }
            return Ok(s.clone());
        }
        let s = self.read_master(self.masters[at])?;
        self.master_read.insert(at, s.clone());
        Ok(s)
    }

    /// The section a master page defines, read from it.
    fn read_master(&mut self, node: &Node) -> Result<Section> {
        #[cfg(test)]
        MASTERS_READ.with(|c| c.set(c.get() + 1));
        let mut s = Section {
            width: 11906,
            height: 16838,
            ..Section::default()
        };
        let layout = node
            .attr("style:page-layout-name")
            .and_then(|l| self.ms.page_layouts.get(l))
            .cloned()
            .unwrap_or_default();
        if let Some(v) = layout.twips("fo:page-width") {
            s.width = v;
        }
        if let Some(v) = layout.twips("fo:page-height") {
            s.height = v;
        }
        s.landscape = layout.get("style:print-orientation") == Some("landscape");
        for (k, slot) in [
            ("fo:margin-top", &mut s.top),
            ("fo:margin-bottom", &mut s.bottom),
            ("fo:margin-left", &mut s.left),
            ("fo:margin-right", &mut s.right),
        ] {
            if let Some(v) = layout.twips(k) {
                *slot = v;
            } else if let Some(v) = layout.twips("fo:margin") {
                *slot = v;
            }
        }
        if layout
            .get("style:writing-mode")
            .is_some_and(|w| w.starts_with("rl"))
        {
            s.bidi = true;
        }
        if let Some(f) = layout.get("style:num-format") {
            s.page_fmt = match f {
                "i" => Some("lowerRoman"),
                "I" => Some("upperRoman"),
                "a" => Some("lowerLetter"),
                "A" => Some("upperLetter"),
                _ => None,
            };
        }
        if let Some(n) = layout
            .get("style:first-page-number")
            .and_then(|v| v.parse::<u32>().ok())
        {
            s.page_start = Some(n);
        }
        // Page borders.
        for (name, slot) in [
            ("top", &mut s.page_borders.top),
            ("left", &mut s.page_borders.left),
            ("bottom", &mut s.page_borders.bottom),
            ("right", &mut s.page_borders.right),
        ] {
            let v = layout
                .get(&format!("fo:border-{name}"))
                .or_else(|| layout.get("fo:border"));
            if let Some(v) = v {
                *slot = props::border(v, None);
            }
        }
        // Headers and footers: the body starts below them.
        let mut top = s.top;
        let mut bottom = s.bottom;
        let mut header_blocks: [Option<Vec<Block>>; 3] = [None, None, None];
        let mut footer_blocks: [Option<Vec<Block>>; 3] = [None, None, None];
        self.scope = Scope::Master;
        self.in_header = true;
        for (is_header, names) in [
            (
                true,
                ["style:header", "style:header-left", "style:header-first"],
            ),
            (
                false,
                ["style:footer", "style:footer-left", "style:footer-first"],
            ),
        ] {
            for (k, n) in names.iter().enumerate() {
                let Some(h) = node.child(n) else { continue };
                if h.attr("style:display") == Some("false") {
                    continue;
                }
                let blocks = self.blocks(h)?;
                if is_header {
                    header_blocks[k] = Some(blocks);
                } else {
                    footer_blocks[k] = Some(blocks);
                }
            }
        }
        self.in_header = false;
        self.scope = Scope::Content;
        let height = |prefix: &str| {
            let h = layout
                .twips(&format!("{prefix}:fo:min-height"))
                .unwrap_or(0);
            let m = layout
                .twips(&format!("{prefix}:fo:margin-bottom"))
                .or_else(|| layout.twips(&format!("{prefix}:fo:margin-top")))
                .unwrap_or(0);
            (h, m)
        };
        if header_blocks.iter().any(|h| h.is_some()) {
            let (h, m) = height("header");
            s.header = top;
            top += h + m;
        }
        if footer_blocks.iter().any(|h| h.is_some()) {
            let (h, m) = height("footer");
            s.footer = bottom;
            bottom += h + m;
        }
        s.top = top;
        s.bottom = bottom;
        let [hd, hl, hf] = header_blocks;
        let [fd, fl, ff] = footer_blocks;
        s.headers = HeaderFooter {
            default: hd,
            even: hl,
            first: hf,
        };
        s.footers = HeaderFooter {
            default: fd,
            even: fl,
            first: ff,
        };
        s.title_page = s.headers.first.is_some() || s.footers.first.is_some();
        if s.headers.even.is_some() || s.footers.even.is_some() {
            self.even_odd = true;
        }
        Ok(s)
    }

    fn body(&mut self, body: &Node) -> Result<()> {
        self.cur_master = String::new();
        let blocks = self.blocks_top(body)?;
        self.doc.body = blocks;
        let m = if self.cur_master.is_empty() {
            self.default_master()
        } else {
            self.cur_master.clone()
        };
        self.doc.section = self.section_of(&m)?;
        Ok(())
    }

    /// Ends the section in progress on the last paragraph of `out`.
    pub(crate) fn end_section(&mut self, out: &mut Vec<Block>) -> Result<()> {
        let m = if self.cur_master.is_empty() {
            self.default_master()
        } else {
            self.cur_master.clone()
        };
        let s = self.section_of(&m)?;
        match out.last_mut() {
            Some(Block::Para(p)) if p.section.is_none() => p.section = Some(Box::new(s)),
            _ => out.push(Block::Para(Para {
                section: Some(Box::new(s)),
                ..Para::default()
            })),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::office::docs::limits::Limits;

    #[test]
    fn style_names_are_decoded() {
        assert_eq!(decode_name("Heading_20_1"), "Heading 1");
        assert_eq!(decode_name("List_5f_Bullet"), "List_Bullet");
        assert_eq!(decode_name("plain"), "plain");
        assert_eq!(decode_name("a_zz_b"), "a_zz_b");
        assert_eq!(decode_name("_20"), "_20");
    }

    /// The first paragraph of a flat document whose automatic styles are
    /// `styles`: a paragraph of style "C" holding one run.
    fn paragraph_of(styles: &str) -> Para {
        let x = format!(
            r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:mimetype="application/vnd.oasis.opendocument.text"><office:automatic-styles>{styles}</office:automatic-styles><office:body><office:text><text:p text:style-name="C">x</text:p></office:text></office:body></office:document>"#
        );
        let mut b = Budget::new(Limits::default());
        let d = read_fodt(x.as_bytes(), &mut b).unwrap();
        d.body
            .iter()
            .find_map(|b| match b {
                Block::Para(p) => Some(p.clone()),
                _ => None,
            })
            .unwrap()
    }

    /// Names of signs alone give one id, which each style but the first
    /// numbers without going through the numbers before.
    #[test]
    fn styles_whose_names_give_one_id_are_numbered_at_once() {
        let styles: String = (1..=300)
            .map(|n| {
                let name = "-".repeat(n);
                format!(r#"<style:style style:name="{name}" style:family="paragraph"/>"#)
            })
            .collect();
        let x = format!(
            r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0"><office:styles>{styles}</office:styles><office:body><office:text/></office:body></office:document>"#
        );
        ID_TRIES.with(|c| c.set(0));
        let mut b = Budget::new(Limits::default());
        let d = read_fodt(x.as_bytes(), &mut b).unwrap();
        let ids: HashSet<&str> = d.styles.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids.len(), 300);
        assert_eq!(ID_TRIES.with(|c| c.get()), 299);
    }

    fn first_run(p: &Para) -> &Run {
        p.content
            .iter()
            .find_map(|i| match i {
                Inline::Run(r) => Some(r),
                _ => None,
            })
            .unwrap()
    }

    /// Found by the `docs_odt` fuzz target: an indent past what an `i32` of
    /// twips holds was negated.
    #[test]
    fn an_indent_of_any_size_is_read() {
        for (indent, hanging) in [("-99999999999in", true), ("99999999999in", false)] {
            let p = paragraph_of(&format!(
                r#"<style:style style:name="C" style:family="paragraph"><style:paragraph-properties fo:text-indent="{indent}"/></style:style>"#
            ));
            assert_eq!(p.props.ind_hanging.is_some(), hanging, "{indent}");
            assert_eq!(p.props.ind_first_line.is_some(), !hanging, "{indent}");
        }
    }

    #[test]
    fn a_shorthand_of_a_style_replaces_the_sides_of_its_parent() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:paragraph-properties fo:border-left="2pt solid #ff0000" fo:border-top="2pt solid #ff0000"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:paragraph-properties fo:border="1pt solid #0000ff" fo:border-top="1pt solid #00ff00"/></style:style>"##,
        );
        let b = &p.props.borders;
        let color = |s: &Option<Border>| s.as_ref().map(|b| b.color);
        // The style's own side stays, the others are its shorthand.
        assert_eq!(color(&b.top), Some(Color::Rgb(0x00FF00)));
        assert_eq!(color(&b.left), Some(Color::Rgb(0x0000FF)));
        assert_eq!(color(&b.right), Some(Color::Rgb(0x0000FF)));
    }

    #[test]
    fn the_nearer_style_gives_the_colour_whichever_way() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:text-properties style:use-window-font-color="true"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties fo:color="#ff0000"/></style:style>"##,
        );
        assert_eq!(first_run(&p).props.color, Some(Color::Rgb(0xFF0000)));
    }

    #[test]
    fn a_percentage_size_is_taken_of_the_size_of_the_parent_style() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:text-properties fo:font-size="20pt"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties fo:font-size="50%"/></style:style>"##,
        );
        assert_eq!(first_run(&p).props.size, Some(20));
    }

    #[test]
    fn a_margin_shorthand_gives_the_four_margins_and_replaces_the_sides_of_the_parent() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:paragraph-properties fo:margin-left="2cm" fo:margin-top="2cm"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:paragraph-properties fo:margin="1cm" fo:margin-top="3cm"/></style:style>"##,
        );
        let p = &p.props;
        // The style's own side stays, the others are its shorthand.
        assert_eq!(p.space_before, Some(1701));
        assert_eq!(p.ind_left, Some(567));
        assert_eq!(p.ind_right, Some(567));
        assert_eq!(p.space_after, Some(567));
    }

    #[test]
    fn a_margin_percentage_is_taken_of_the_margin_of_the_parent_style() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:paragraph-properties fo:margin-left="2cm"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:paragraph-properties fo:margin="50%"/></style:style>"##,
        );
        assert_eq!(p.props.ind_left, Some(567));
        // No margin to take it of: a percentage gives no margin.
        assert_eq!(p.props.ind_right, None);
    }

    #[test]
    fn a_margin_percentage_of_a_named_style_is_taken_of_the_margin_of_its_parent() {
        let x = r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:mimetype="application/vnd.oasis.opendocument.text"><office:styles><style:style style:name="P" style:family="paragraph"><style:paragraph-properties fo:margin-left="2cm"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:paragraph-properties fo:margin="50%"/></style:style></office:styles><office:body><office:text><text:p>x</text:p></office:text></office:body></office:document>"#;
        let mut b = Budget::new(Limits::default());
        let d = read_fodt(x.as_bytes(), &mut b).unwrap();
        let c = d.styles.iter().find(|s| s.name == "C").unwrap();
        assert_eq!(c.ppr.ind_left, Some(567));
        // No margin to take it of: a percentage gives no margin.
        assert_eq!(c.ppr.ind_right, None);
    }

    #[test]
    fn a_font_family_of_the_asian_script_replaces_the_font_face_of_the_parent() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:text-properties style:font-name-asian="Mincho"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties style:font-family-asian="Gothic"/></style:style>"##,
        );
        assert_eq!(
            first_run(&p).props.fonts.east_asia.as_deref(),
            Some("Gothic")
        );
    }

    #[test]
    fn a_complex_script_percentage_size_is_taken_of_the_size_of_the_parent_style() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:text-properties style:font-size-complex="20pt"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties style:font-size-complex="50%"/></style:style>"##,
        );
        assert_eq!(first_run(&p).props.size_cs, Some(20));
    }

    #[test]
    fn the_underline_attributes_go_together() {
        let underline = |parent: &str, child: &str| {
            let p = paragraph_of(&format!(
                r##"<style:style style:name="P" style:family="paragraph"><style:text-properties {parent}/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties {child}/></style:style>"##
            ));
            first_run(&p).props.underline
        };
        // A style drops the parent's type.
        assert_eq!(
            underline(
                r#"style:text-underline-style="solid" style:text-underline-type="double""#,
                r#"style:text-underline-style="solid""#
            ),
            Some("single")
        );
        // A type drops the parent's style, and with it the line.
        assert_eq!(
            underline(
                r#"style:text-underline-style="solid""#,
                r#"style:text-underline-type="double""#
            ),
            None
        );
        // A colour alone keeps the parent's line and changes its colour.
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:text-properties style:text-underline-style="solid" style:text-underline-color="#ff0000"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties style:text-underline-color="#0000ff"/></style:style>"##,
        );
        let r = &first_run(&p).props;
        assert_eq!(r.underline, Some("single"));
        assert_eq!(r.underline_color, Some(Color::Rgb(0x0000FF)));
    }

    #[test]
    fn the_line_through_attributes_go_together() {
        let p = paragraph_of(
            r##"<style:style style:name="P" style:family="paragraph"><style:text-properties style:text-line-through-style="solid" style:text-line-through-type="double"/></style:style><style:style style:name="C" style:family="paragraph" style:parent-style-name="P"><style:text-properties style:text-line-through-style="solid"/></style:style>"##,
        );
        let r = &first_run(&p).props;
        assert_eq!(r.strike, Some(true));
        assert_eq!(r.dstrike, None);
    }

    /// A master page whose footer holds a footnote is read once like any
    /// other: the sections that use it refer to the one note it made.
    #[test]
    fn a_master_page_that_makes_a_note_is_read_once_and_its_sections_share_it() {
        let x = r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:mimetype="application/vnd.oasis.opendocument.text"><office:automatic-styles><style:style style:name="A" style:family="paragraph" style:master-page-name="Noted"/><style:style style:name="B" style:family="paragraph" style:master-page-name="Plain"/></office:automatic-styles><office:master-styles><style:master-page style:name="Noted"><style:footer><text:p>f<text:note text:note-class="footnote"><text:note-citation>1</text:note-citation><text:note-body><text:p>n</text:p></text:note-body></text:note></text:p></style:footer></style:master-page><style:master-page style:name="Plain"><style:header><text:p>h</text:p></style:header></style:master-page></office:master-styles><office:body><office:text>__BODY__</office:text></office:body></office:document>"#;
        let body: String = (0..10)
            .map(|i| {
                format!(
                    r#"<text:p text:style-name="{}">x</text:p>"#,
                    ["A", "B"][i % 2]
                )
            })
            .collect();
        let mut budget = Budget::new(Limits::default());
        MASTERS_READ.with(|c| c.set(0));
        let d = read_fodt(x.replace("__BODY__", &body).as_bytes(), &mut budget).unwrap();
        // The notes the footers refer to, in the order of the sections.
        let refs: Vec<u32> = d
            .body
            .iter()
            .filter_map(|b| match b {
                Block::Para(p) => p.section.as_deref(),
                _ => None,
            })
            .filter_map(|s| s.footers.default.as_ref())
            .flatten()
            .filter_map(|b| match b {
                Block::Para(p) => Some(p),
                _ => None,
            })
            .flat_map(|p| &p.content)
            .filter_map(|i| match i {
                Inline::Run(r) => Some(r),
                _ => None,
            })
            .flat_map(|r| &r.items)
            .filter_map(|i| match i {
                RunItem::FootnoteRef(id) => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(refs, [1, 1, 1, 1, 1]);
        assert_eq!(d.footnotes.len(), 1);
        // Each master page once, for the five sections of the first and the
        // five of the second.
        assert_eq!(MASTERS_READ.with(|c| c.get()), 2);
    }

    /// 10,000 paragraphs that switch between two of 5,000 master pages, so
    /// that each ends a section: a master page is found by a lookup of its
    /// name and read once, and each section after the first of a master is a
    /// copy of it that counts against the limits as its headers read again
    /// would (a paragraph each). A scan of the master pages for each section
    /// compares keys for each of them, and a read for each section shows in
    /// the count of master pages read.
    #[test]
    fn a_master_page_is_read_once_for_the_sections_that_use_it() {
        use crate::formats::office::common::key::COMPARED;
        const MASTERS: usize = 5_000;
        const PARAGRAPHS: usize = 10_000;
        let mut masters: String = (0..MASTERS - 2)
            .map(|i| {
                format!(
                    r#"<style:master-page style:name="M{i}" style:page-layout-name="L1"><style:header><text:p>unused</text:p></style:header></style:master-page>"#
                )
            })
            .collect();
        masters += r#"<style:master-page style:name="Portrait" style:page-layout-name="L1"><style:header><text:p>first</text:p></style:header></style:master-page><style:master-page style:name="Landscape" style:page-layout-name="L2"><style:header><text:p>second</text:p></style:header></style:master-page>"#;
        let body: String = (0..PARAGRAPHS)
            .map(|i| format!(r#"<text:p text:style-name="P{}">x</text:p>"#, i % 2))
            .collect();
        let x = format!(
            r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:mimetype="application/vnd.oasis.opendocument.text"><office:automatic-styles><style:page-layout style:name="L1"><style:page-layout-properties fo:page-width="20cm" fo:page-height="30cm"/></style:page-layout><style:page-layout style:name="L2"><style:page-layout-properties fo:page-width="29.7cm" fo:page-height="21cm" style:print-orientation="landscape"/></style:page-layout><style:style style:name="P0" style:family="paragraph" style:master-page-name="Portrait"/><style:style style:name="P1" style:family="paragraph" style:master-page-name="Landscape"/></office:automatic-styles><office:master-styles>{masters}</office:master-styles><office:body><office:text>{body}</office:text></office:body></office:document>"#
        );
        let header_text = |s: &Section| -> String {
            let Some(blocks) = &s.headers.default else {
                return String::new();
            };
            blocks
                .iter()
                .filter_map(|b| match b {
                    Block::Para(p) => Some(p),
                    _ => None,
                })
                .flat_map(|p| &p.content)
                .filter_map(|i| match i {
                    Inline::Run(r) => Some(r),
                    _ => None,
                })
                .flat_map(|r| &r.items)
                .filter_map(|t| match t {
                    RunItem::Text(t) => Some(t.as_str()),
                    _ => None,
                })
                .collect()
        };
        let mut budget = Budget::new(Limits::default());
        MASTERS_READ.with(|c| c.set(0));
        COMPARED.with(|c| c.set(0));
        let d = read_fodt(x.as_bytes(), &mut budget).unwrap();
        let (read, compared) = (MASTERS_READ.with(|c| c.get()), COMPARED.with(|c| c.get()));
        assert_eq!(d.body.len(), PARAGRAPHS);
        // Each paragraph but the last ends the section of its master page;
        // the last one's is the document's.
        for (i, block) in d.body.iter().enumerate() {
            let Block::Para(p) = block else { panic!("{i}") };
            let (width, header) = if i % 2 == 0 {
                (11339, "first")
            } else {
                (16838, "second")
            };
            if i + 1 < PARAGRAPHS {
                let s = p
                    .section
                    .as_deref()
                    .unwrap_or_else(|| panic!("no section {i}"));
                assert_eq!((s.width, header_text(s).as_str()), (width, header), "{i}");
            } else {
                assert!(p.section.is_none());
                assert_eq!(
                    (d.section.width, header_text(&d.section).as_str()),
                    (width, header)
                );
            }
        }
        // The master pages that were used, once each.
        assert_eq!(read, 2, "{read} master pages read");
        // A paragraph of the header for each section, and one for each
        // paragraph of the body.
        assert_eq!(budget.paragraphs, 2 * PARAGRAPHS as u64);
        assert!(
            compared >= PARAGRAPHS as u64,
            "the count reaches the lookups: {compared}"
        );
        assert!(
            compared <= 4 * (PARAGRAPHS + MASTERS) as u64,
            "{compared} comparisons for {PARAGRAPHS} sections of {MASTERS} master pages"
        );
    }

    /// What a copy of the headers and footers of a master page counts against
    /// the limits is what reading them counted: the same paragraphs, table
    /// cells and memory, the text of two text boxes included, one of them in a
    /// link.
    #[test]
    fn a_copy_of_a_master_page_counts_what_its_read_counted() {
        let frame = |text: &str| {
            format!(
                r#"<draw:frame text:anchor-type="as-char" svg:width="2cm" svg:height="1cm"><draw:text-box>{text}</draw:text-box></draw:frame>"#
            )
        };
        let blocks = format!(
            r##"<text:p>head <text:span>bold</text:span></text:p><table:table><table:table-column table:number-columns-repeated="2"/><table:table-row><table:table-cell><text:p>a</text:p></table:table-cell><table:table-cell><text:p>b</text:p><text:p>c</text:p></table:table-cell></table:table-row></table:table><text:p>{}</text:p><text:p><text:a xlink:href="#x">{}</text:a></text:p>"##,
            frame("<text:p>t1</text:p><text:p>t2</text:p>"),
            frame("<text:p>u</text:p>"),
        );
        // The same document, the one paragraph of its body in the master
        // page with no header or in the one with the header and the footer.
        let read = |master: &str| {
            let x = format!(
                r#"<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:xlink="http://www.w3.org/1999/xlink" office:mimetype="application/vnd.oasis.opendocument.text"><office:automatic-styles><style:style style:name="P" style:family="paragraph" style:master-page-name="{master}"/></office:automatic-styles><office:master-styles><style:master-page style:name="Empty"/><style:master-page style:name="Heads"><style:header>{blocks}</style:header><style:footer>{blocks}</style:footer></style:master-page></office:master-styles><office:body><office:text><text:p text:style-name="P">x</text:p></office:text></office:body></office:document>"#
            );
            let mut budget = Budget::new(Limits::default());
            let d = read_fodt(x.as_bytes(), &mut budget).unwrap();
            (d, budget)
        };
        let (_, empty) = read("Empty");
        let (d, heads) = read("Heads");
        let mut copy = Budget::new(Limits::default());
        for hf in [&d.section.headers, &d.section.footers] {
            for blocks in [&hf.default, &hf.even, &hf.first].into_iter().flatten() {
                copy.copied(blocks).unwrap();
            }
        }
        // Nine paragraphs and two cells in each of the header and the footer.
        assert_eq!((copy.paragraphs, copy.cells), (18, 4));
        assert_eq!(
            (copy.paragraphs, copy.cells, copy.used()),
            (
                heads.paragraphs - empty.paragraphs,
                heads.cells - empty.cells,
                heads.used() - empty.used()
            )
        );
    }
}
