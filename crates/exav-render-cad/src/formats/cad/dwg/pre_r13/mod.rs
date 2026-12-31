//! DWG of releases before R13 (AC2.10 to AC1009), read into the model. The
//! file's structure is [`exav_unpack::dwg::pre_r13`]'s, which the scanner
//! reads too; what the tables and entities say is here. What comes out is the
//! DXF reader's sections, joined by its own R12 step.

mod entities;
#[cfg(test)]
mod tests;

#[cfg(test)]
use exav_unpack::dwg::pre_r13::crc16;
use std::collections::{HashMap, HashSet};

use exav_unpack::dwg::pre_r13::{Bytes, File, TableKind};
use exav_unpack::dwg::{self, Decoder};
use exav_unpack::dxf::{Tag, Value};

use super::super::dxf::{self, Ctx, Raw};
use super::super::model::*;
use super::super::{Error, Limits};
use entities::{Sink, warn};

use exav_unpack::dwg::pre_r13::VARIABLES_AT;
pub(in crate::formats::cad) use exav_unpack::dwg::pre_r13::reads;

/// The points among the header variables.
trait Points {
    fn point2(&self, at: usize) -> Option<Vec2>;
    fn point3(&self, at: usize) -> Option<Vec3>;
}

impl Points for File<'_> {
    fn point2(&self, at: usize) -> Option<Vec2> {
        Some(Vec2::new(self.f64(at)?, self.f64(at + 8)?))
    }

    fn point3(&self, at: usize) -> Option<Vec3> {
        Some(Vec3::new(
            self.f64(at)?,
            self.f64(at + 8)?,
            self.f64(at + 16)?,
        ))
    }
}

/// The records of a table, its faults said.
fn records<'a>(file: &File<'a>, kind: TableKind, ctx: &mut Ctx<'_>) -> Vec<Bytes<'a>> {
    let (records, problems) = file.table(kind);
    for p in problems {
        warn(ctx, p);
    }
    records
}

/// A fixed-width string field: up to its first NUL, decoded.
fn field(record: Bytes<'_>, at: usize, len: usize, ctx: &mut Ctx<'_>) -> String {
    let b = record.slice(at, len).unwrap_or(&[]);
    let b = b.split(|&c| c == 0).next().unwrap_or(&[]);
    string(b, ctx)
}

/// Bytes of the drawing's code page as a string, within the string limit.
/// A DWG holds control characters as they are: no carets to undo.
pub(super) fn string(b: &[u8], ctx: &mut Ctx<'_>) -> String {
    ctx.text_as_written(&Tag {
        code: 1,
        value: Value::Text(b),
    })
}

struct Tables {
    layers: Vec<String>,
    linetypes: Vec<String>,
    styles: Vec<String>,
    dim_styles: Vec<String>,
    /// Block names, made unique, and each definition's offset in the block
    /// section.
    blocks: Vec<(String, usize)>,
}

fn read_tables(file: &File<'_>, raw: &mut Raw, ctx: &mut Ctx<'_>) -> Tables {
    // Where a record's own fields start, after its name.
    let data = file.record_data();

    let linetypes = records(file, TableKind::Linetype, ctx);
    let mut linetype_names = Vec::new();
    for r in &linetypes {
        let name = field(*r, 1, 32, ctx);
        let count = usize::from(r.u8(data + 49).unwrap_or(0)).min(12);
        let mut l = Linetype {
            name: name.clone(),
            flags: i16::from(r.u8(0).unwrap_or(0)),
            description: field(*r, data, 48, ctx),
            pattern_length: r.f64(data + 50).unwrap_or(0.0),
            ..Linetype::default()
        };
        for i in 0..count {
            let Some(length) = r.f64(data + 58 + 8 * i) else {
                break;
            };
            l.elements.push(LinetypeElement {
                length,
                scale: 1.0,
                ..LinetypeElement::default()
            });
        }
        linetype_names.push(name);
        raw.linetypes.push(l);
    }

    let mut layer_names = Vec::new();
    for r in records(file, TableKind::Layer, ctx) {
        let name = field(r, 1, 32, ctx);
        let color = r.i16(data).unwrap_or(7);
        let linetype = r
            .i16(data + 2)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| linetype_names.get(i).cloned())
            .unwrap_or_else(|| "Continuous".to_string());
        layer_names.push(name.clone());
        raw.layers.push(Layer {
            name,
            flags: i16::from(r.u8(0).unwrap_or(0)),
            color: Color::from_aci(i64::from(color)),
            off: color < 0,
            linetype,
            ..Layer::default()
        });
    }

    let mut style_names = Vec::new();
    for r in records(file, TableKind::Style, ctx) {
        let name = field(r, 1, 32, ctx);
        let bigfont = if r.0.len() >= data + 97 + 64 {
            field(r, data + 97, 64, ctx)
        } else {
            String::new()
        };
        style_names.push(name.clone());
        raw.text_styles.push(TextStyle {
            name,
            flags: i16::from(r.u8(0).unwrap_or(0) & 0x05),
            height: r.f64(data).unwrap_or(0.0),
            width_factor: r.f64(data + 8).unwrap_or(1.0),
            oblique: r.f64(data + 16).unwrap_or(0.0),
            generation: i16::from(r.u8(data + 24).unwrap_or(0)),
            last_height: r.f64(data + 25).unwrap_or(0.0),
            font_file: field(r, data + 33, 64, ctx),
            bigfont_file: bigfont,
            ..TextStyle::default()
        });
    }

    let mut blocks = Vec::new();
    let mut seen = HashSet::new();
    for (i, r) in records(file, TableKind::Block, ctx).into_iter().enumerate() {
        let mut name = field(r, 1, 32, ctx);
        // Anonymous blocks share a name (`*X`, `*D`), which inserts and
        // dimensions refer to here: each gets its own.
        if !seen.insert(name.to_ascii_uppercase()) || name.starts_with('*') && name.len() == 2 {
            name = format!("{name}{i}");
            seen.insert(name.to_ascii_uppercase());
        }
        let at = (r.u32(data).unwrap_or(0) & 0x00FF_FFFF) as usize;
        blocks.push((name, at));
    }

    // R11's further tables are located among its header variables.
    for r in records(file, TableKind::Vport, ctx) {
        let p2 = |at: usize| Vec2::new(r.f64(at).unwrap_or(0.0), r.f64(at + 8).unwrap_or(0.0));
        let p3 = |at: usize| {
            Vec3::new(
                r.f64(at).unwrap_or(0.0),
                r.f64(at + 8).unwrap_or(0.0),
                r.f64(at + 16).unwrap_or(0.0),
            )
        };
        raw.vports.push(VPort {
            name: field(r, 1, 32, ctx),
            flags: i16::from(r.u8(0).unwrap_or(0)),
            lower_left: p2(35),
            upper_right: p2(51),
            target: p3(67),
            view_direction: p3(91),
            twist: r.f64(115).unwrap_or(0.0),
            height: r.f64(123).unwrap_or(1.0),
            center: p2(131),
            aspect_ratio: r.f64(147).unwrap_or(1.0),
            ..VPort::default()
        });
    }
    for r in records(file, TableKind::DimStyle, ctx) {
        let real = |i: usize| r.f64(35 + 8 * i).unwrap_or(0.0);
        raw.dim_styles.push(DimStyle {
            name: field(r, 1, 32, ctx),
            flags: i16::from(r.u8(0).unwrap_or(0)),
            dimscale: real(0),
            dimasz: real(1),
            dimexo: real(2),
            dimexe: real(4),
            dimdle: real(6),
            dimtxt: real(9),
            dimtsz: real(11),
            dimlfac: real(13),
            ..DimStyle::default()
        });
    }

    Tables {
        layers: layer_names,
        linetypes: linetype_names,
        styles: style_names,
        dim_styles: raw.dim_styles.iter().map(|s| s.name.clone()).collect(),
        blocks,
    }
}

/// The header variables into `raw.header`.
fn read_header(file: &File<'_>, id: &str, tables: &Tables, raw: &mut Raw) {
    let h = &mut raw.header;
    raw.has_header = true;
    h.acadver = id.to_string();
    h.version = Version::from_acadver(id);
    if let Some(v) = file.point3(VARIABLES_AT) {
        h.insbase = v;
    }
    if let Some(v) = file.point3(0x78) {
        h.extmin = v;
    }
    if let Some(v) = file.point3(0x90) {
        h.extmax = v;
    }
    if let Some(v) = file.point2(0xA8) {
        h.limmin = v;
    }
    if let Some(v) = file.point2(0xB8) {
        h.limmax = v;
    }
    if let Some(v) = file.f64(0x132) {
        h.ltscale = v;
    }
    if let Some(v) = file.f64(0x13A) {
        h.textsize = v;
    }
    let named = |names: &[String], at: usize| {
        file.i16(at)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| names.get(i).cloned())
    };
    if let Some(n) = named(&tables.layers, 0x14A) {
        h.clayer = n;
    }
    if let Some(n) = named(&tables.styles, 0x18E) {
        h.textstyle = n;
    }
    if file.r11
        && let Some(v) = file.i16(0x156)
    {
        h.psltscale = v != 0;
    }
    if let Some(v) = file.i16(0x12C) {
        h.fillmode = v != 0;
    }
    if let Some(v) = file.i16(0x164) {
        h.lunits = v;
    }
    if let Some(v) = file.i16(0x166) {
        h.luprec = v;
    }
    if let Some(v) = file.f64(0x1A3) {
        h.dimscale = v;
    }
    if let Some(v) = file.f64(0x1AB) {
        h.dimasz = v;
    }
    if let Some(v) = file.f64(0x1DB) {
        h.dimtxt = v;
    }
    if let Some(v) = file.f64(0x353) {
        h.angbase = v;
    }
    if let Some(v) = file.i16(0x35B) {
        h.angdir = v;
    }
    if let Some(v) = file.i16(0x35D) {
        h.pdmode = v;
    }
    if let Some(v) = file.f64(0x35F) {
        h.pdsize = v;
    }
    if let Some(v) = file.i16(0x3ED) {
        h.mirrtext = v != 0;
    }
    if let Some(v) = file.i16(0x631) {
        h.tilemode = v != 0;
    }
    if let Some(v) = file.f64(0x6AB) {
        h.dimgap = v;
    }
    if let Some(v) = file.point3(0x637) {
        h.pextmin = v;
    }
    if let Some(v) = file.point3(0x64F) {
        h.pextmax = v;
    }
    if let Some(v) = file.point2(0x667) {
        h.plimmin = v;
    }
    if let Some(v) = file.point2(0x677) {
        h.plimmax = v;
    }
    if let Some(v) = file.point3(0x687) {
        h.pinsbase = v;
    }
}

pub(super) fn read(bytes: &[u8], id: &str, limits: &Limits) -> Result<Drawing, Error> {
    if !reads(id) {
        return Err(Error::Unsupported(id.to_string()));
    }
    let file = File::open(bytes, id).map_err(|why| Error::Damaged(why.to_string()))?;

    let mut ctx = Ctx::new(limits);
    // R11 writes its code page's number; earlier releases wrote none.
    let number = file.i16(0x3F9).and_then(|n| u16::try_from(n).ok());
    let code_page = number
        .filter(|_| file.r11)
        .and_then(dwg::code_page_name)
        .filter(|n| *n != "UNDEFINED")
        .unwrap_or("");
    let (decoder, known) = Decoder::for_drawing(id, code_page);
    ctx.decoder = decoder;
    ctx.code_page = Decoder::for_drawing("AC1018", code_page).0;
    if !known {
        ctx.warn(
            WarningKind::UnsupportedCodePage,
            format!("code page {code_page} is not supported; read as Windows-1252"),
        );
    }

    let mut raw = Raw::default();
    let tables = read_tables(&file, &mut raw, &mut ctx);
    read_header(&file, id, &tables, &mut raw);
    raw.header.code_page = code_page.to_string();
    ctx.version = raw.header.version;
    // Viewports name their frozen layers.
    dxf::number_table_entries(&mut raw);
    ctx.layer_handles = raw
        .layers
        .iter()
        .map(|l| (l.name.clone(), l.handle))
        .collect();

    // The entities, block and extra sections.
    let mut sink = Sink::new(&file, &tables, &mut ctx, &mut raw.entities);
    let crc_failures = file.walk(&mut sink);
    let mut definitions: HashMap<usize, Block> = sink.finish(crc_failures);

    for (name, at) in &tables.blocks {
        let mut block = definitions.remove(at).unwrap_or_else(|| Block {
            explodable: true,
            scalable: true,
            ..Block::default()
        });
        block.name.clone_from(name);
        raw.blocks.push(block);
    }
    Ok(dxf::build_drawing(raw, ctx))
}
