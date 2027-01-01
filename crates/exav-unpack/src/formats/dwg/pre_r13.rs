//! DWG of releases before R13 (AC2.10 to AC1009): the file is fixed-layout
//! tables and a byte stream of entities, unlike the bit-coded objects of R13
//! on. This is the structure of the file, for a reader of drawings to build on
//! (exav-render's) and for the scanner: the header, the tables, the records and
//! how blocks, inserts and polylines group them. What an entity's own fields
//! say is left to the caller.
//!
//! The layout follows the Kaitai descriptions of Michal Josef Špaček
//! (CAD-Format-DWG-AC1009, -AC1006 and -AC2_10, BSD 2-Clause), checked
//! against the bytes of drawings and against their DXF conversions.
//!
//! The header's variables are at fixed offsets, later releases appending to
//! them; five tables are located by the header, R11's VPORT and DIMSTYLE by
//! variables. Entities are records of `type, mode, length`, the length
//! counting the whole record, in the entities section, the block section
//! (BLOCK to ENDBLK runs, found by the table's offsets) and an extra section
//! reached by JUMP records.

use std::collections::HashSet;

pub const LINE: u8 = 1;
pub const POINT: u8 = 2;
pub const CIRCLE: u8 = 3;
pub const SHAPE: u8 = 4;
pub const REPEAT: u8 = 5;
pub const ENDREP: u8 = 6;
pub const TEXT: u8 = 7;
pub const ARC: u8 = 8;
pub const TRACE: u8 = 9;
pub const LOAD: u8 = 10;
pub const SOLID: u8 = 11;
pub const BLOCK: u8 = 12;
pub const ENDBLK: u8 = 13;
pub const INSERT: u8 = 14;
pub const ATTDEF: u8 = 15;
pub const ATTRIB: u8 = 16;
pub const SEQEND: u8 = 17;
pub const JUMP: u8 = 18;
pub const POLYLINE: u8 = 19;
pub const VERTEX: u8 = 20;
pub const LINE3D: u8 = 21;
pub const FACE3D: u8 = 22;
pub const DIMENSION: u8 = 23;
pub const VIEWPORT: u8 = 24;

/// The mode bits that say which common fields a record has.
pub const HAS_COLOR: u8 = 0x01;
pub const HAS_LINETYPE: u8 = 0x02;
/// For a line, point or face: no third coordinate.
pub const HAS_ELEVATION: u8 = 0x04;
pub const HAS_THICKNESS: u8 = 0x08;
pub const HAS_HANDLE: u8 = 0x20;
/// R11: a byte of further flags follows the options.
pub const HAS_EXTRA: u8 = 0x40;

const EXTRA_EXTENDED_DATA: u8 = 0x02;
/// The entity is in paper space, on the viewport it names.
const EXTRA_PAPER: u8 = 0x04;

/// The first of the five table descriptors.
const TABLES_AT: usize = 0x2C;
/// Where the header variables start, the first of them right after the table
/// descriptors.
pub const VARIABLES_AT: usize = 0x5E;

/// The releases read: AC2.x (R2.1 and 2.2), AC1001 to AC1009 (R2.22 to R12).
pub fn reads(id: &str) -> bool {
    matches!(id, "AC2.10" | "AC2.21" | "AC2.22")
        || id.len() == 6 && id.starts_with("AC100") && id != "AC1000"
}

/// How data fails to be what the file says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Damage {
    Truncated,
    Malformed,
}

/// A part of the file that could not be read as it says.
#[derive(Debug)]
pub struct Problem {
    pub damage: Damage,
    pub why: String,
}

impl Problem {
    fn new(damage: Damage, why: impl Into<String>) -> Self {
        Self {
            damage,
            why: why.into(),
        }
    }
}

/// Little-endian reads at checked offsets.
#[derive(Clone, Copy)]
pub struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn slice(&self, at: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(at..at.checked_add(len)?)
    }

    pub fn u8(&self, at: usize) -> Option<u8> {
        self.0.get(at).copied()
    }

    fn array<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.slice(at, N)?.try_into().ok()
    }

    pub fn u16(&self, at: usize) -> Option<u16> {
        self.array(at).map(u16::from_le_bytes)
    }

    pub fn i16(&self, at: usize) -> Option<i16> {
        self.array(at).map(i16::from_le_bytes)
    }

    pub fn u32(&self, at: usize) -> Option<u32> {
        self.array(at).map(u32::from_le_bytes)
    }

    /// A real; a NaN or infinity, which no drawing holds, reads as zero.
    pub fn f64(&self, at: usize) -> Option<f64> {
        self.array(at)
            .map(f64::from_le_bytes)
            .map(|v| if v.is_finite() { v } else { 0.0 })
    }
}

/// CRC-16 (the reflected 0x8005 polynomial) from 0xC0C1, which R11 writes
/// after each entity and table record.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xC0C1;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn crc_holds(record: &[u8]) -> bool {
    match record.split_last_chunk::<2>() {
        Some((body, crc)) => crc16(body) == u16::from_le_bytes(*crc),
        None => false,
    }
}

/// A big-endian number of up to 8 bytes: a handle.
fn be(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0, |n, &c| n << 8 | u64::from(c))
}

/// The tables of a drawing that are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKind {
    Block,
    Layer,
    Style,
    Linetype,
    /// R11.
    Vport,
    /// R11.
    DimStyle,
}

impl TableKind {
    pub const ALL: [TableKind; 6] = [
        TableKind::Linetype,
        TableKind::Layer,
        TableKind::Style,
        TableKind::Block,
        TableKind::Vport,
        TableKind::DimStyle,
    ];

    fn name(self) -> &'static str {
        match self {
            TableKind::Block => "BLOCK",
            TableKind::Layer => "LAYER",
            TableKind::Style => "STYLE",
            TableKind::Linetype => "LTYPE",
            TableKind::Vport => "VPORT",
            TableKind::DimStyle => "DIMSTYLE",
        }
    }
}

/// The header of a drawing.
pub struct File<'a> {
    bytes: Bytes<'a>,
    /// R11 on: records have a use count and a CRC, and linetype indexes
    /// take two bytes.
    pub r11: bool,
    /// R10 on: points have a third coordinate where the mode does not leave
    /// it out; before, lines, points and dimensions are flat.
    pub r10: bool,
    /// Where the header ends: the start of the entities.
    header_end: usize,
}

impl<'a> File<'a> {
    /// `id` is the version ID ([`reads`]). `Err` says why no header is read.
    pub fn open(data: &'a [u8], id: &str) -> Result<Self, &'static str> {
        let bytes = Bytes(data);
        let header_end = bytes.u32(0x14).ok_or("no header")? as usize;
        if header_end < VARIABLES_AT || header_end > data.len() {
            return Err("the header does not locate the entities");
        }
        Ok(File {
            bytes,
            r11: id >= "AC1007" && id.starts_with("AC1"),
            r10: id >= "AC1006" && id.starts_with("AC1"),
            header_end,
        })
    }

    /// Bytes of the name field of a table record, after its flag byte.
    pub fn record_data(&self) -> usize {
        // R11 has a use count after the name.
        if self.r11 { 35 } else { 33 }
    }

    /// The header variable at `at`, when the file's release has it.
    pub fn var(&self, at: usize, len: usize) -> Option<Bytes<'a>> {
        (at.checked_add(len)? <= self.header_end)
            .then(|| self.bytes.slice(at, len).map(Bytes))
            .flatten()
    }

    pub fn f64(&self, at: usize) -> Option<f64> {
        self.var(at, 8)?.f64(0)
    }

    pub fn i16(&self, at: usize) -> Option<i16> {
        self.var(at, 2)?.i16(0)
    }

    /// The records of a table, as far as they are in the file, and what is
    /// wrong with them.
    pub fn table(&self, kind: TableKind) -> (Vec<Bytes<'a>>, Vec<Problem>) {
        let (mut out, mut problems) = (Vec::new(), Vec::new());
        let data = self.record_data();
        let (at, min) = match kind {
            TableKind::Block => (TABLES_AT, data + 4),
            TableKind::Layer => (TABLES_AT + 10, data + 4),
            TableKind::Style => (TABLES_AT + 20, data + 97),
            TableKind::Linetype => (TABLES_AT + 30, data + 48 + 2 + 8),
            TableKind::Vport => (0x500, 193),
            TableKind::DimStyle => (0x522, 35 + 8 * 15),
        };
        // A descriptor of 10 bytes: record length, count, first record.
        let Some(d) = self.var(at, 10) else {
            return (out, problems);
        };
        let size = usize::from(d.u16(0).unwrap_or(0));
        let count = usize::from(d.u16(2).unwrap_or(0));
        let first = d.u32(6).unwrap_or(0) as usize;
        let what = kind.name();
        if count == 0 {
            return (out, problems);
        }
        if size < min {
            problems.push(Problem::new(
                Damage::Malformed,
                format!("the {what} table's records of {size} bytes are too short"),
            ));
            return (out, problems);
        }
        let mut bad = 0usize;
        for i in 0..count {
            let record = i
                .checked_mul(size)
                .and_then(|o| first.checked_add(o))
                .and_then(|at| self.bytes.slice(at, size));
            let Some(record) = record else {
                problems.push(Problem::new(
                    Damage::Truncated,
                    format!("the {what} table ends after {i} of {count} records"),
                ));
                break;
            };
            if self.r11 && !crc_holds(record) {
                bad += 1;
            }
            out.push(Bytes(record));
        }
        if bad > 0 {
            problems.push(Problem::new(
                Damage::Malformed,
                format!("{bad} records of the {what} table fail their CRC"),
            ));
        }
        (out, problems)
    }

    /// Reads the entities section, then the block section, handing `sink` what
    /// they hold in order. Returns the entities that fail their CRC.
    pub fn walk(&self, sink: &mut dyn Records<'a>) -> usize {
        let section = |at: usize, size: usize| {
            let at32 = self.bytes.u32(at).unwrap_or(0) as usize;
            let size32 = (self.bytes.u32(size).unwrap_or(0) & 0x00FF_FFFF) as usize;
            (at32, at32.saturating_add(size32))
        };
        let entities_end = self.bytes.u32(0x18).unwrap_or(0) as usize;
        let blocks = section(0x1C, 0x20);
        let extra = section(0x24, 0x28);
        let mut stream = Stream {
            file: self,
            block_base: blocks.0,
            extra_base: extra.0,
            jumps: HashSet::new(),
            budget: self.bytes.0.len(),
            crc_failures: 0,
            stopped: false,
            peeked: None,
            pos: 0,
            end: 0,
        };
        stream.entities((self.header_end, entities_end), sink);
        stream.blocks(blocks, sink);
        stream.crc_failures
    }
}

/// What [`File::walk`] hands over. The entities between [`Records::block`] and
/// [`Records::block_end`] are the block's, those outside the drawing's.
pub trait Records<'a> {
    fn problem(&mut self, problem: Problem);
    /// An entity. The attributes of an insert, or the vertices of a polyline,
    /// come between it and [`Records::entity_end`].
    fn entity(&mut self, record: Record<'a>);
    fn attribute(&mut self, record: Record<'a>);
    /// The vertices of a polyline follow, if it has any.
    fn vertices(&mut self) {}
    fn vertex(&mut self, record: Record<'a>);
    fn entity_end(&mut self) {}
    /// A BLOCK record, `offset` bytes into the block section.
    fn block(&mut self, record: Record<'a>, offset: usize);
    /// The end of the block, with its ENDBLK record when it has one.
    fn block_end(&mut self, record: Option<Record<'a>>);
}

/// A record of the stream.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    at: usize,
    pub kind: u8,
    pub mode: u8,
    /// The whole record, its length included.
    bytes: &'a [u8],
}

/// What the common fields of a record say.
#[derive(Default)]
pub struct Common<'a> {
    /// The index of its layer.
    pub layer: i16,
    /// Which of its type's own fields follow.
    pub opts: u16,
    pub color: Option<u8>,
    /// The index of its linetype.
    pub linetype: Option<i16>,
    pub elevation: Option<f64>,
    pub thickness: f64,
    pub handle: u64,
    pub paper_space: bool,
    /// Extended data, as written.
    pub extended: &'a [u8],
}

impl Common<'_> {
    pub fn has(&self, bit: u32) -> bool {
        self.opts & (1 << bit) != 0
    }
}

impl<'a> Record<'a> {
    /// The common fields, and the type's own to read after them.
    pub fn common(&self, file: &File<'_>) -> (Common<'a>, Fields<'a>) {
        let trailer = if file.r11 { 2 } else { 0 };
        let body = self
            .bytes
            .get(..self.bytes.len().saturating_sub(trailer))
            .unwrap_or(&[]);
        let mut f = Fields::new(body);
        f.at = 4;
        let mut c = Common {
            layer: f.i16(),
            opts: f.u16(),
            ..Common::default()
        };
        let extra = if file.r11 && self.mode & HAS_EXTRA != 0 {
            f.u8()
        } else {
            0
        };
        c.paper_space = extra & EXTRA_PAPER != 0;
        if extra & EXTRA_EXTENDED_DATA != 0 {
            let len = usize::from(f.u16());
            c.extended = f.take(len);
        }
        if self.mode & HAS_COLOR != 0 {
            c.color = Some(f.u8());
        }
        if self.mode & HAS_LINETYPE != 0 {
            c.linetype = Some(if file.r11 {
                f.i16()
            } else {
                i16::from(f.u8() as i8)
            });
        }
        if self.mode & HAS_ELEVATION != 0 && !matches!(self.kind, LINE | POINT | FACE3D) {
            c.elevation = Some(f.f64());
        }
        if self.mode & HAS_THICKNESS != 0 {
            c.thickness = f.f64();
        }
        if self.mode & HAS_HANDLE != 0 {
            let len = usize::from(f.u8());
            c.handle = be(f.take(len));
        }
        if c.paper_space {
            f.u16();
        }
        (c, f)
    }

    /// The file of the external reference a BLOCK record names (R11), whose
    /// common fields are read.
    pub fn xref_path(
        file: &File<'_>,
        common: &Common<'_>,
        fields: &mut Fields<'a>,
    ) -> Option<&'a [u8]> {
        (file.r11 && common.has(1)).then(|| fields.text())
    }
}

/// The fields of one record, read in order. Past its end every field is
/// zero and `short` is set.
pub struct Fields<'a> {
    bytes: Bytes<'a>,
    pub at: usize,
    pub short: bool,
}

impl<'a> Fields<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Fields {
            bytes: Bytes(data),
            at: 0,
            short: false,
        }
    }

    pub fn take(&mut self, len: usize) -> &'a [u8] {
        match self.bytes.slice(self.at, len) {
            Some(b) => {
                self.at += len;
                b
            }
            None => {
                self.short = true;
                self.at = self.bytes.0.len();
                &[]
            }
        }
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        self.take(N).try_into().unwrap_or([0; N])
    }

    pub fn u8(&mut self) -> u8 {
        u8::from_le_bytes(self.array())
    }

    pub fn i16(&mut self) -> i16 {
        i16::from_le_bytes(self.array())
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.array())
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.array())
    }

    pub fn f64(&mut self) -> f64 {
        let v = f64::from_le_bytes(self.array());
        if v.is_finite() { v } else { 0.0 }
    }

    /// A string after its length, up to its first NUL.
    pub fn text(&mut self) -> &'a [u8] {
        let len = usize::from(self.u16());
        let b = self.take(len);
        b.split(|&c| c == 0).next().unwrap_or(&[])
    }
}

struct Stream<'a, 'f> {
    file: &'f File<'a>,
    block_base: usize,
    extra_base: usize,
    /// JUMP records followed, so that a chain of them cannot loop.
    jumps: HashSet<usize>,
    /// Bytes of records left to read: no file holds a record twice.
    budget: usize,
    crc_failures: usize,
    stopped: bool,
    /// A record read and put back.
    peeked: Option<Record<'a>>,
    pos: usize,
    end: usize,
}

impl<'a> Stream<'a, '_> {
    fn open(&mut self, (start, end): (usize, usize)) {
        self.pos = start;
        self.end = end;
        self.peeked = None;
    }

    fn stop(&mut self, sink: &mut dyn Records<'a>, damage: Damage, why: String) {
        if !self.stopped {
            sink.problem(Problem::new(damage, why));
        }
        self.stopped = true;
        self.pos = self.end;
    }

    /// The next record of the open section, jumps followed and erased
    /// entities passed over.
    fn next(&mut self, sink: &mut dyn Records<'a>) -> Option<Record<'a>> {
        if let Some(r) = self.peeked.take() {
            return Some(r);
        }
        loop {
            let at = self.pos;
            if at == self.end {
                return None;
            }
            let bytes = self.file.bytes;
            let head = bytes.slice(at, 4).map(Bytes);
            let len = head.and_then(|h| h.u16(2)).map_or(0, usize::from);
            let record = bytes.slice(at, len).filter(|_| len >= 4);
            let Some(bytes) = record else {
                self.stop(
                    sink,
                    Damage::Truncated,
                    format!("the entities stop at byte {at}: no record there"),
                );
                return None;
            };
            let Some(left) = self.budget.checked_sub(len) else {
                self.stop(
                    sink,
                    Damage::Malformed,
                    "the entity records lead back to records already read".to_string(),
                );
                return None;
            };
            self.budget = left;
            self.pos = at + len;
            let head = Bytes(bytes);
            let kind = head.u8(0).unwrap_or(0);
            let mode = head.u8(1).unwrap_or(0);
            if kind == JUMP {
                let Some(to) = head.u32(4) else {
                    continue;
                };
                if !self.jumps.insert(at) {
                    self.stop(
                        sink,
                        Damage::Malformed,
                        format!("the jump at byte {at} is part of a loop"),
                    );
                    return None;
                }
                let offset = (to & 0x00FF_FFFF) as usize;
                self.pos = match to >> 24 {
                    f if f & 0x80 != 0 => self.extra_base.saturating_add(offset),
                    f if f & 0x40 != 0 => self.block_base.saturating_add(offset),
                    _ => offset,
                };
                continue;
            }
            // Erased.
            if kind & 0x80 != 0 {
                continue;
            }
            if self.file.r11 && !crc_holds(bytes) {
                self.crc_failures += 1;
            }
            return Some(Record {
                at,
                kind,
                mode,
                bytes,
            });
        }
    }

    fn next_if(&mut self, kind: u8, sink: &mut dyn Records<'a>) -> Option<Record<'a>> {
        let r = self.next(sink)?;
        if r.kind == kind {
            Some(r)
        } else {
            self.peeked = Some(r);
            None
        }
    }

    /// The entities of a section.
    fn entities(&mut self, section: (usize, usize), sink: &mut dyn Records<'a>) {
        self.open(section);
        while let Some(r) = self.next(sink) {
            if matches!(r.kind, BLOCK | ENDBLK) {
                sink.problem(Problem::new(
                    Damage::Malformed,
                    "a block begins or ends among the entities",
                ));
                continue;
            }
            self.entity(r, sink);
        }
    }

    /// The block definitions.
    fn blocks(&mut self, section: (usize, usize), sink: &mut dyn Records<'a>) {
        if section.1 <= section.0 {
            return;
        }
        self.open(section);
        while let Some(r) = self.next(sink) {
            if r.kind != BLOCK {
                if r.kind != ENDBLK {
                    sink.problem(Problem::new(
                        Damage::Malformed,
                        format!("an entity of type {} outside a block, skipped", r.kind),
                    ));
                }
                continue;
            }
            sink.block(r, r.at.wrapping_sub(self.block_base));
            let mut end = None;
            while let Some(r) = self.next(sink) {
                match r.kind {
                    ENDBLK => {
                        end = Some(r);
                        break;
                    }
                    BLOCK => {
                        self.peeked = Some(r);
                        sink.problem(Problem::new(Damage::Malformed, "a block without its end"));
                        break;
                    }
                    _ => self.entity(r, sink),
                }
            }
            sink.block_end(end);
        }
    }

    /// One entity and, for an insert or a polyline, the records that follow
    /// it.
    fn entity(&mut self, r: Record<'a>, sink: &mut dyn Records<'a>) {
        if matches!(r.kind, SEQEND | VERTEX | ATTRIB) {
            sink.problem(Problem::new(
                Damage::Malformed,
                "a vertex, attribute or end of sequence without its owner, skipped",
            ));
            return;
        }
        // Shape files loaded, which hold nothing drawn.
        if r.kind == LOAD {
            return;
        }
        sink.entity(r);
        match r.kind {
            // The mode's top bit: attributes follow.
            INSERT if r.mode & 0x80 != 0 => {
                while let Some(a) = self.next_if(ATTRIB, sink) {
                    sink.attribute(a);
                }
                let _ = self.next_if(SEQEND, sink);
            }
            POLYLINE => {
                sink.vertices();
                while let Some(v) = self.next_if(VERTEX, sink) {
                    sink.vertex(v);
                }
                let _ = self.next_if(SEQEND, sink);
            }
            _ => {}
        }
        sink.entity_end();
    }
}
