//! The DXF reader: exav-unpack's records into sections, sections into a
//! [`Drawing`].

mod build;
mod entities;
mod header;
mod objects;
mod tables;
#[cfg(test)]
mod tests;

use std::borrow::Cow;

// The pre-R13 DWG reader gives these the sections of an R12 drawing.
pub(super) use build::{build as build_drawing, number_table_entries};
pub(super) use entities::r12_viewport;

use exav_unpack::dxf::{Decoder, Parts, Record, Records, Stop, Tag, Value, looks_like_dxf};

use super::model::*;
use super::{Error, Limits};

/// A DXF string with its control characters back (DXF reference, "ASCII
/// Control Characters in DXF Files"): AutoCAD writes one as a caret and the
/// letter 64 above it (`^J` for a line feed, `^I` for a tab), and a caret
/// as caret, space. A caret before anything else is left as written.
pub(crate) fn carets(s: &str) -> Cow<'_, str> {
    if !s.contains('^') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '^' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some(' ') => {
                chars.next();
                out.push('^');
            }
            Some(n @ '@'..='_') => {
                chars.next();
                out.push(char::from(n as u8 - 0x40));
            }
            _ => out.push('^'),
        }
    }
    Cow::Owned(out)
}

/// Reader state shared by the section parsers.
pub(crate) struct Ctx<'l> {
    pub limits: &'l Limits,
    pub decoder: Decoder,
    /// The drawing's code page also from 2007 on, for the strings of proxy
    /// graphics.
    pub code_page: Decoder,
    pub version: Version,
    pub warnings: Vec<Warning>,
    pub warnings_dropped: usize,
    /// The first limit reached, whatever room `warnings` has.
    pub limit_reached: Option<String>,
    /// Entities read so far, attributes included.
    pub entities: usize,
    entity_limit_hit: bool,
    /// The item limit was reported for the record being parsed.
    item_limit_hit: bool,
    /// Layer names and handles, once the tables are read: R12 viewports
    /// name their frozen layers.
    pub layer_handles: Vec<(String, Handle)>,
    /// Each INSERT's extension dictionary, by the insert's handle: where its
    /// clipping boundary is found once the objects are read.
    pub insert_dictionaries: std::collections::HashMap<u64, u64>,
    /// SPATIAL_FILTER objects, by handle.
    pub spatial_filters: std::collections::HashMap<u64, InsertClip>,
    held: super::Held,
}

impl<'l> Ctx<'l> {
    pub(super) fn new(limits: &'l Limits) -> Ctx<'l> {
        Ctx {
            limits,
            decoder: Decoder::GUESS,
            code_page: Decoder::GUESS,
            version: Version::R12,
            warnings: Vec::new(),
            warnings_dropped: 0,
            limit_reached: None,
            entities: 0,
            entity_limit_hit: false,
            item_limit_hit: false,
            layer_handles: Vec::new(),
            insert_dictionaries: Default::default(),
            spatial_filters: Default::default(),
            held: Default::default(),
        }
    }

    pub fn warn(&mut self, kind: WarningKind, message: impl Into<String>) {
        let message = message.into();
        if kind == WarningKind::LimitReached && self.limit_reached.is_none() {
            self.limit_reached = Some(message.clone());
        }
        if self.warnings.len() < self.limits.max_warnings {
            self.warnings.push(Warning { kind, message });
        } else {
            self.warnings_dropped = self.warnings_dropped.saturating_add(1);
        }
    }

    /// A string value, decoded, its carets undone ([`carets`]) and cut to
    /// the string limit.
    pub fn text(&mut self, tag: &Tag<'_>) -> String {
        let s = self.text_as_written(tag);
        match carets(&s) {
            Cow::Owned(o) => o,
            Cow::Borrowed(_) => s,
        }
    }

    /// [`Ctx::text`] with the carets left in, for a string read in chunks.
    pub(super) fn text_as_written(&mut self, tag: &Tag<'_>) -> String {
        let bytes = match tag.value {
            Value::Text(_) | Value::Bytes(_) => tag.bytes(),
            // A binary file's number where a string belongs.
            Value::Int(v) => return v.to_string(),
            Value::Double(v) => return v.to_string(),
        };
        let max = self.limits.max_string_bytes;
        let mut s = self.decoder.decode(bytes.get(..max).unwrap_or(bytes));
        if bytes.len() > max {
            self.warn(
                WarningKind::LimitReached,
                format!("a string of {} bytes was cut to {max}", bytes.len()),
            );
            let mut end = max.min(s.len());
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
        s
    }

    /// Append to a string already read (MTEXT chunks), within the limit,
    /// carets left in: a chunk may end inside one ([`carets`] the whole).
    pub fn append_text(&mut self, into: &mut String, tag: &Tag<'_>) {
        let more = self.text_as_written(tag);
        let room = self.limits.max_string_bytes.saturating_sub(into.len());
        if more.len() <= room {
            into.push_str(&more);
            return;
        }
        let mut end = room;
        while !more.is_char_boundary(end) {
            end -= 1;
        }
        into.push_str(more.get(..end).unwrap_or(""));
        let max = self.limits.max_string_bytes;
        self.warn(
            WarningKind::LimitReached,
            format!("a text was cut to the string limit of {max} bytes"),
        );
    }

    /// Counts `bytes` more of the vertices of proxy graphics; false, said
    /// once, when they do not fit. The other lists take a few times what the
    /// file writes them in.
    pub fn hold(&mut self, bytes: usize) -> bool {
        match self.held.take(bytes, self.limits) {
            Ok(()) => true,
            Err(why) => {
                if let Some(why) = why {
                    self.warn(WarningKind::LimitReached, why);
                }
                false
            }
        }
    }

    /// Whether a list of `len` items may take one more.
    pub fn room(&mut self, len: usize) -> bool {
        if len < self.limits.max_items {
            return true;
        }
        if !self.item_limit_hit {
            self.item_limit_hit = true;
            self.warn(
                WarningKind::LimitReached,
                format!("an entity or object had more than {} items", len),
            );
        }
        false
    }

    /// Count one entity; false once the limit is reached.
    pub fn count_entity(&mut self) -> bool {
        if self.entities < self.limits.max_entities {
            self.entities += 1;
            return true;
        }
        if !self.entity_limit_hit {
            self.entity_limit_hit = true;
            self.warn(
                WarningKind::LimitReached,
                format!("entities past the first {} were dropped", self.entities),
            );
        }
        false
    }

    pub(super) fn start_record(&mut self) {
        self.item_limit_hit = false;
    }
}

/// What the sections hold before blocks and entities are put together.
#[derive(Default)]
pub(crate) struct Raw {
    pub header: Header,
    pub has_header: bool,
    pub layers: Vec<Layer>,
    pub linetypes: Vec<Linetype>,
    pub text_styles: Vec<TextStyle>,
    pub dim_styles: Vec<DimStyle>,
    pub vports: Vec<VPort>,
    /// BLOCK_RECORD entries: handle, name, layout, units, explodable,
    /// scalable.
    pub block_records: Vec<Block>,
    /// BLOCK definitions with their entities, and the owner handle each
    /// BLOCK gave.
    pub blocks: Vec<Block>,
    /// The ENTITIES section.
    pub entities: Vec<Entity>,
    pub layouts: Vec<Layout>,
    pub dictionaries: Vec<Dictionary>,
    pub sort_tables: Vec<SortEntsTable>,
    pub image_defs: Vec<ImageDef>,
    pub underlay_defs: Vec<UnderlayDef>,
    pub mline_styles: Vec<MLineStyle>,
    pub mleader_styles: Vec<MLeaderStyle>,
    pub preview: Option<Preview>,
    /// The hyperlinks of the records' extended data, each distinct one once.
    pub hyperlinks: Vec<Hyperlink>,
}

struct Reader<'a, 'l> {
    records: Records<'a>,
    ctx: Ctx<'l>,
    raw: Raw,
    /// The links of `raw.hyperlinks`, to leave out a repeat.
    link_seen: std::collections::HashSet<Hyperlink>,
    /// A link was left out for the limit on entities.
    link_cut: bool,
}

pub(crate) fn read(bytes: &[u8], limits: &Limits) -> Result<Drawing, Error> {
    if !looks_like_dxf(bytes) {
        return Err(Error::NotDxf);
    }
    let mut r = Reader {
        records: Records::new(bytes),
        ctx: Ctx::new(limits),
        raw: Raw::default(),
        link_seen: Default::default(),
        link_cut: false,
    };
    let mut sections = 0;
    let mut ended = false;
    while let Some(rec) = r.records.next() {
        if rec.is("EOF") {
            ended = true;
            break;
        }
        if !rec.is("SECTION") {
            r.ctx.warn(
                WarningKind::Malformed,
                format!("{} outside any section, skipped", rec.type_name()),
            );
            continue;
        }
        sections += 1;
        r.section(rec);
    }
    if sections == 0 {
        return Err(Error::Damaged("no section".to_string()));
    }
    if r.link_cut {
        r.ctx.warn(
            WarningKind::LimitReached,
            format!(
                "hyperlinks past the first {} were dropped",
                r.raw.hyperlinks.len()
            ),
        );
    }
    match r.records.stop().cloned() {
        Some(Stop::BadCode(at)) => r.ctx.warn(
            WarningKind::Malformed,
            format!("reading stopped at byte {at}: not a group code"),
        ),
        Some(Stop::Truncated) => r.ctx.warn(
            WarningKind::Truncated,
            format!("the file is cut short at byte {}", r.records.offset()),
        ),
        None if !ended => r
            .ctx
            .warn(WarningKind::Truncated, "the file ends without EOF"),
        None => {}
    }
    Ok(build::build(r.raw, r.ctx))
}

impl<'a> Reader<'a, '_> {
    fn section(&mut self, rec: Record<'a>) {
        let name = rec
            .tags
            .iter()
            .find(|t| t.code == 2)
            .map(|t| {
                String::from_utf8_lossy(t.bytes())
                    .trim()
                    .to_ascii_uppercase()
            })
            .unwrap_or_default();
        match name.as_str() {
            "HEADER" => {
                header::read(&rec.tags, &mut self.raw, &mut self.ctx);
                self.skip_to_endsec();
            }
            "TABLES" => self.tables(),
            "BLOCKS" => self.blocks(),
            "ENTITIES" => {
                let mut out = std::mem::take(&mut self.raw.entities);
                self.entities_until_end(&mut out);
                self.raw.entities = out;
                self.skip_to_endsec();
            }
            "OBJECTS" => self.objects(),
            "THUMBNAILIMAGE" => {
                self.raw.preview = super::preview::from_dxf(&rec.tags);
                self.skip_to_endsec();
            }
            _ => self.skip_to_endsec(),
        }
    }

    /// The hyperlinks in the extended data of `rec`, read as the DWG reader
    /// reads them (`exav_unpack::dwg::parse_hyperlinks`): the strings of group
    /// 1000 and the braces of group 1002 after the group 1001 `PE_URL`. Each
    /// distinct link is kept once, up to the limit on entities.
    fn links(&mut self, rec: &Record<'a>) {
        if !rec.tags.iter().any(|t| t.code == 1001) {
            return;
        }
        let parts = Parts::new(&rec.tags, false);
        let Some(tags) = parts.xdata(exav_unpack::dwg::HYPERLINK_APP) else {
            return;
        };
        let items: Vec<(i16, exav_unpack::dwg::EedValue<'_>)> = tags
            .iter()
            .filter_map(|t| match t.code {
                1000 => Some((1000, exav_unpack::dwg::EedValue::Unicode(self.ctx.text(t)))),
                1002 if t.is("{") => Some((1002, exav_unpack::dwg::EedValue::Open(true))),
                1002 if t.is("}") => Some((1002, exav_unpack::dwg::EedValue::Open(false))),
                _ => None,
            })
            .collect();
        for link in exav_unpack::dwg::parse_hyperlinks(&items, &Decoder::UTF8) {
            if self.link_seen.contains(&link) {
                continue;
            }
            if self.raw.hyperlinks.len() >= self.ctx.limits.max_entities {
                self.link_cut = true;
                return;
            }
            self.link_seen.insert(link.clone());
            self.raw.hyperlinks.push(link);
        }
    }

    /// Whether the next record ends the section being read: ENDSEC, or one
    /// that only appears outside a section (a missing ENDSEC).
    fn at_section_end(&mut self) -> bool {
        match self.records.peek() {
            None => true,
            Some(r) => r.is("ENDSEC") || r.is("SECTION") || r.is("EOF"),
        }
    }

    fn skip_to_endsec(&mut self) {
        while !self.at_section_end() {
            self.records.next();
        }
        if self.records.peek().is_some_and(|r| r.is("ENDSEC")) {
            self.records.next();
        }
    }

    fn tables(&mut self) {
        while !self.at_section_end() {
            let Some(rec) = self.records.next() else {
                break;
            };
            if !rec.is("TABLE") {
                continue;
            }
            let table = rec
                .tags
                .iter()
                .find(|t| t.code == 2)
                .map(|t| {
                    String::from_utf8_lossy(t.bytes())
                        .trim()
                        .to_ascii_uppercase()
                })
                .unwrap_or_default();
            loop {
                if self.at_section_end() {
                    break;
                }
                let Some(entry) = self.records.next() else {
                    break;
                };
                if entry.is("ENDTAB") {
                    break;
                }
                if entry.is("TABLE") {
                    // A missing ENDTAB: start over with this table.
                    self.ctx.warn(
                        WarningKind::Malformed,
                        format!("table {table} has no ENDTAB"),
                    );
                    break;
                }
                self.ctx.start_record();
                tables::entry(&table, &entry, &mut self.raw, &mut self.ctx);
            }
        }
        self.skip_to_endsec();
        build::number_table_entries(&mut self.raw);
        self.ctx.layer_handles = self
            .raw
            .layers
            .iter()
            .map(|l| (l.name.clone(), l.handle))
            .collect();
    }

    fn blocks(&mut self) {
        while !self.at_section_end() {
            let Some(rec) = self.records.next() else {
                break;
            };
            if !rec.is("BLOCK") {
                if !rec.is("ENDBLK") {
                    self.ctx.warn(
                        WarningKind::Malformed,
                        format!("{} outside a block, skipped", rec.type_name()),
                    );
                }
                continue;
            }
            self.ctx.start_record();
            let mut block = tables::block(&rec, &mut self.ctx);
            let mut entities = Vec::new();
            self.entities_until_end(&mut entities);
            block.entities = entities;
            if let Some(end) = self.records.next_if(|r| r.is("ENDBLK")) {
                let parts = Parts::new(&end.tags, false);
                block.end_handle = Handle(parts.handle());
            }
            self.raw.blocks.push(block);
        }
        self.skip_to_endsec();
    }

    /// Entities up to ENDBLK, ENDSEC or the start of a block, which are left
    /// unread.
    fn entities_until_end(&mut self, out: &mut Vec<Entity>) {
        loop {
            match self.records.peek() {
                None => return,
                Some(r)
                    if r.is("ENDBLK")
                        || r.is("BLOCK")
                        || r.is("ENDSEC")
                        || r.is("SECTION")
                        || r.is("EOF") =>
                {
                    return;
                }
                _ => {}
            }
            let Some(rec) = self.records.next() else {
                return;
            };
            if rec.is("SEQEND") || rec.is("VERTEX") || rec.is("ATTRIB") {
                self.ctx.warn(
                    WarningKind::Malformed,
                    format!("{} without its owner, skipped", rec.type_name()),
                );
                continue;
            }
            self.links(&rec);
            let counted = self.ctx.count_entity();
            self.ctx.start_record();
            let entity = counted.then(|| entities::entity(&rec, &mut self.ctx));
            // Followers are read either way, so that they are not taken for
            // entities of their own.
            match entity {
                Some(mut e) => {
                    self.followers(&mut e);
                    out.push(e);
                }
                None => {
                    let mut dropped = Entity::default();
                    self.followers(&mut dropped);
                }
            }
        }
    }

    /// The ATTRIB entities after an INSERT, the VERTEX entities after a
    /// POLYLINE, and the SEQEND that closes them.
    fn followers(&mut self, e: &mut Entity) {
        let (follower, is_insert) = match &e.kind {
            EntityKind::Insert(_) => ("ATTRIB", true),
            EntityKind::Polyline(_) => ("VERTEX", false),
            _ => return,
        };
        while let Some(rec) = self.records.next_if(|r| r.is(follower)) {
            self.links(&rec);
            self.ctx.start_record();
            match &mut e.kind {
                EntityKind::Insert(ins) if is_insert => {
                    if !self.ctx.count_entity() {
                        continue;
                    }
                    let a = entities::entity(&rec, &mut self.ctx);
                    if self.ctx.room(ins.attributes.len()) {
                        ins.attributes.push(a);
                    }
                }
                EntityKind::Polyline(p) => {
                    let v = entities::vertex(&rec, &mut self.ctx);
                    if self.ctx.room(p.vertices.len()) {
                        p.vertices.push(v);
                    }
                }
                _ => {}
            }
        }
        // The SEQEND, whose handle nothing needs.
        let _ = self.records.next_if(|r| r.is("SEQEND"));
    }

    fn objects(&mut self) {
        while !self.at_section_end() {
            let Some(rec) = self.records.next() else {
                break;
            };
            self.links(&rec);
            self.ctx.start_record();
            objects::object(&rec, &mut self.raw, &mut self.ctx);
        }
        self.skip_to_endsec();
    }
}
