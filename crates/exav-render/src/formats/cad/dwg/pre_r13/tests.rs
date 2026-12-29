//! Drawings written by the code below, laid out as the reader expects them.

use super::super::super::model::*;
use super::super::super::{Error, Limits, read_dwg, read_dwg_with};
use super::crc16;

/// The releases the writer makes, one per family of layouts.
#[derive(Clone, Copy, PartialEq)]
enum V {
    R2_10,
    R9,
    R10,
    R11,
}

impl V {
    fn id(self) -> &'static [u8; 6] {
        match self {
            V::R2_10 => b"AC2.10",
            V::R9 => b"AC1004",
            V::R10 => b"AC1006",
            V::R11 => b"AC1009",
        }
    }

    fn header_end(self) -> usize {
        match self {
            V::R2_10 => 741,
            V::R9 => 1007,
            V::R10 => 1100,
            V::R11 => 1743,
        }
    }

    fn r11(self) -> bool {
        self == V::R11
    }
}

fn le16(v: &mut Vec<u8>, n: u16) {
    v.extend_from_slice(&n.to_le_bytes());
}

fn le32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_le_bytes());
}

fn reals(v: &mut Vec<u8>, n: &[f64]) {
    for n in n {
        v.extend_from_slice(&n.to_le_bytes());
    }
}

fn counted(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    le16(&mut v, s.len() as u16);
    v.extend_from_slice(s.as_bytes());
    v
}

fn fixed(s: &str, len: usize) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.resize(len, 0);
    v
}

/// One entity record's fields.
#[derive(Default, Clone)]
struct E {
    kind: u8,
    mode: u8,
    layer: i16,
    opts: u16,
    /// R11's further flags, written when `mode` has 0x40.
    extra: u8,
    extended: Vec<u8>,
    /// What follows the flags: colour, linetype, elevation, thickness,
    /// handle, viewport, then the type's own.
    rest: Vec<u8>,
}

fn e(kind: u8, rest: Vec<u8>) -> E {
    E {
        kind,
        rest,
        ..E::default()
    }
}

fn r(n: &[f64]) -> Vec<u8> {
    let mut v = Vec::new();
    reals(&mut v, n);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

impl E {
    fn bytes(&self, v: V) -> Vec<u8> {
        let mut body = Vec::new();
        le16(&mut body, self.layer as u16);
        le16(&mut body, self.opts);
        if v.r11() && self.mode & 0x40 != 0 {
            body.push(self.extra);
            if self.extra & 0x02 != 0 {
                le16(&mut body, self.extended.len() as u16);
                body.extend_from_slice(&self.extended);
            }
        }
        body.extend_from_slice(&self.rest);
        record(v, self.kind, self.mode, &body)
    }
}

fn record(v: V, kind: u8, mode: u8, body: &[u8]) -> Vec<u8> {
    let len = 4 + body.len() + if v.r11() { 2 } else { 0 };
    let mut out = vec![kind, mode];
    le16(&mut out, len as u16);
    out.extend_from_slice(body);
    if v.r11() {
        let crc = crc16(&out);
        le16(&mut out, crc);
    }
    out
}

/// A jump to `to`, `flag` in its top byte.
fn jump(v: V, flag: u8, to: usize) -> Vec<u8> {
    let mut body = Vec::new();
    le32(&mut body, u32::from(flag) << 24 | to as u32);
    record(v, 18, 0, &body)
}

struct Doc {
    v: V,
    layers: Vec<(&'static str, i16, i16)>,
    linetypes: Vec<(&'static str, Vec<f64>)>,
    styles: Vec<(&'static str, &'static str)>,
    /// Name and records, BLOCK and ENDBLK included.
    blocks: Vec<(&'static str, Vec<u8>)>,
    entities: Vec<u8>,
    extra: Vec<u8>,
    /// Header variables: offset and bytes.
    variables: Vec<(usize, Vec<u8>)>,
}

impl Doc {
    fn new(v: V) -> Doc {
        Doc {
            v,
            layers: vec![("0", 7, 0), ("RED", 1, 1), ("OFF", -3, 0)],
            linetypes: vec![("CONTINUOUS", vec![]), ("DASHED", vec![0.5, -0.25])],
            styles: vec![("STANDARD", "txt"), ("ROMAN", "romans")],
            blocks: Vec::new(),
            entities: Vec::new(),
            extra: Vec::new(),
            variables: Vec::new(),
        }
    }

    fn push(&mut self, e: E) {
        let b = e.bytes(self.v);
        self.entities.extend(b);
    }

    fn table_record(&self, name: &str, fields: &[u8]) -> Vec<u8> {
        let mut out = vec![0x40];
        out.extend(fixed(name, 32));
        if self.v.r11() {
            le16(&mut out, 0);
        }
        out.extend_from_slice(fields);
        if self.v.r11() {
            let crc = crc16(&out);
            le16(&mut out, crc);
        }
        out
    }

    fn build(&self) -> Vec<u8> {
        let v = self.v;
        let mut block_section = Vec::new();
        let mut block_records = Vec::new();
        for (name, records) in &self.blocks {
            let mut fields = Vec::new();
            le32(&mut fields, block_section.len() as u32);
            if v.r11() {
                fields.extend([0; 4]);
            }
            block_records.push(self.table_record(name, &fields));
            block_section.extend_from_slice(records);
        }
        let layers: Vec<_> = self
            .layers
            .iter()
            .map(|(name, color, linetype)| {
                let mut f = Vec::new();
                le16(&mut f, *color as u16);
                le16(&mut f, *linetype as u16);
                self.table_record(name, &f)
            })
            .collect();
        let styles: Vec<_> = self
            .styles
            .iter()
            .map(|(name, font)| {
                let mut f = r(&[0.0, 1.0, 0.0]);
                f.push(0);
                reals(&mut f, &[0.2]);
                f.extend(fixed(font, 64));
                if v != V::R2_10 {
                    f.extend(fixed("", 64));
                }
                self.table_record(name, &f)
            })
            .collect();
        let linetypes: Vec<_> = self
            .linetypes
            .iter()
            .map(|(name, dashes)| {
                let mut f = fixed("", 48);
                f.extend([b'A', dashes.len() as u8]);
                reals(&mut f, &[dashes.iter().map(|d| d.abs()).sum()]);
                let mut all = dashes.clone();
                all.resize(12, 0.0);
                reals(&mut f, &all);
                self.table_record(name, &f)
            })
            .collect();

        let es = v.header_end();
        let ee = es + self.entities.len();
        let mut at = ee;
        let mut tables = Vec::new();
        let mut descriptors = Vec::new();
        for records in [&block_records, &layers, &styles, &linetypes, &Vec::new()] {
            let size = records.first().map_or(0, Vec::len);
            le16(&mut descriptors, size as u16);
            le16(&mut descriptors, records.len() as u16);
            le16(&mut descriptors, 0);
            le32(&mut descriptors, at as u32);
            for rec in records {
                tables.extend_from_slice(rec);
                at += rec.len();
            }
        }
        let blocks_at = at;
        let extra_at = blocks_at + block_section.len();

        let mut out = v.id().to_vec();
        out.resize(0x0C, 0);
        out.push(1);
        out.extend([3, 0, 5, 0]);
        out.resize(0x14, 0);
        le32(&mut out, es as u32);
        le32(&mut out, ee as u32);
        le32(&mut out, blocks_at as u32);
        le32(&mut out, block_section.len() as u32 | 0x4000_0000);
        le32(
            &mut out,
            if self.extra.is_empty() {
                0
            } else {
                extra_at as u32
            },
        );
        le32(&mut out, self.extra.len() as u32 | 0x8000_0000);
        out.extend(descriptors);
        out.resize(es, 0);
        for (offset, bytes) in &self.variables {
            out[*offset..*offset + bytes.len()].copy_from_slice(bytes);
        }
        out.extend_from_slice(&self.entities);
        out.extend(tables);
        out.extend(block_section);
        out.extend_from_slice(&self.extra);
        out
    }

    fn read(&self) -> Drawing {
        read_dwg(&self.build()).expect("a drawing the test wrote reads")
    }
}

fn model(d: &Drawing) -> &[Entity] {
    &d.blocks
        .iter()
        .find(|b| b.is_model_space())
        .unwrap()
        .entities
}

fn kinds(d: &Drawing) -> Vec<&str> {
    model(d).iter().map(Entity::type_name).collect()
}

fn p(x: f64, y: f64, z: f64) -> Vec3 {
    Vec3::new(x, y, z)
}

#[test]
fn r11_common_fields() {
    let mut d = Doc::new(V::R11);
    // Colour, linetype, thickness, handle.
    let mut line = e(
        1,
        cat(&[&[3], &1i16.to_le_bytes(), &r(&[2.5]), &[2, 1, 0x2F]]),
    );
    line.rest.extend(r(&[1., 2., 3., 4., 5., 6.]));
    line.mode = 0x2B;
    line.layer = 1;
    d.push(line);
    // A flat line in paper space: no third coordinates, the viewport's
    // number after the handle.
    let mut flat = e(1, cat(&[&[1, 9], &[1, 0], &r(&[1., 2., 4., 5.])]));
    flat.mode = 0x64;
    flat.extra = 0x04;
    d.push(flat);
    // Erased.
    let mut gone = e(0x81, r(&[0., 0., 0., 1., 1., 0.]));
    gone.layer = 0;
    d.push(gone);

    let drawing = d.read();
    assert!(drawing.warnings.is_empty(), "{:?}", drawing.warnings);
    let m = model(&drawing);
    assert_eq!(m.len(), 1);
    let l = &m[0];
    assert_eq!(l.layer, "RED");
    assert_eq!(l.color, Color::Index(3));
    assert_eq!(l.linetype, "DASHED");
    assert_eq!(l.handle, Handle(0x012F));
    let EntityKind::Line(line) = &l.kind else {
        panic!("{}", l.type_name());
    };
    assert_eq!((line.start, line.end), (p(1., 2., 3.), p(4., 5., 6.)));
    assert_eq!(line.plane.thickness, 2.5);
    let paper = drawing
        .blocks
        .iter()
        .find(|b| b.is_paper_space())
        .expect("paper space");
    let EntityKind::Line(l) = &paper.entities[0].kind else {
        panic!("a line");
    };
    assert_eq!((l.start, l.end), (p(1., 2., 0.), p(4., 5., 0.)));
    assert!(paper.entities[0].paper_space);
}

#[test]
fn r11_curves_and_areas() {
    let mut d = Doc::new(V::R11);
    let elevated = |kind, opts, rest: Vec<u8>| E {
        kind,
        mode: 0x04,
        opts,
        rest: cat(&[&r(&[7.0]), &rest]),
        ..E::default()
    };
    d.push(E {
        kind: 2,
        opts: 0x02,
        rest: r(&[1., 2., 3., 0.5]),
        ..E::default()
    });
    d.push(elevated(3, 0x01, r(&[1., 2., 4., 0., 1., 0.])));
    d.push(elevated(8, 0, r(&[1., 2., 4., 0.25, 1.5])));
    d.push(elevated(11, 0, r(&[0., 0., 1., 0., 0., 1., 1., 1.])));
    d.push(elevated(9, 0, r(&[0., 0., 2., 0., 0., 2., 2., 2.])));
    let mut face = e(22, r(&[0., 0., 1., 1., 0., 2., 0., 1., 3., 1., 1., 4.]));
    face.opts = 0x01;
    face.rest.extend([5, 0]);
    d.push(face);
    let mut shape = e(4, cat(&[&r(&[1., 2., 1.5]), &[3], &r(&[0.5])]));
    shape.opts = 0x01;
    d.push(shape);
    d.push(e(6, Vec::new()));

    let drawing = d.read();
    assert!(drawing.warnings.is_empty(), "{:?}", drawing.warnings);
    let m = model(&drawing);
    assert_eq!(
        kinds(&drawing),
        [
            "POINT", "CIRCLE", "ARC", "SOLID", "TRACE", "3DFACE", "SHAPE", "ENDREP"
        ]
    );
    let EntityKind::Point(point) = &m[0].kind else {
        panic!()
    };
    assert_eq!((point.location, point.x_axis_angle), (p(1., 2., 3.), 0.5));
    let EntityKind::Circle(c) = &m[1].kind else {
        panic!()
    };
    assert_eq!((c.center, c.radius), (p(1., 2., 7.), 4.0));
    assert_eq!(c.plane.extrusion, p(0., 1., 0.));
    let EntityKind::Arc(a) = &m[2].kind else {
        panic!()
    };
    assert_eq!(
        (a.center, a.start_angle, a.end_angle),
        (p(1., 2., 7.), 0.25, 1.5)
    );
    let (EntityKind::Solid(s), EntityKind::Trace(t)) = (&m[3].kind, &m[4].kind) else {
        panic!()
    };
    assert_eq!(s.corners[3], p(1., 1., 7.));
    assert_eq!(t.corners[3], p(2., 2., 7.));
    let EntityKind::Face3D(f) = &m[5].kind else {
        panic!()
    };
    assert_eq!((f.corners[3], f.invisible_edges), (p(1., 1., 4.), 5));
    let EntityKind::Shape(s) = &m[6].kind else {
        panic!()
    };
    assert_eq!((s.insertion, s.size, s.rotation), (p(1., 2., 0.), 1.5, 0.5));
}

#[test]
fn r11_text_and_attributes() {
    let mut d = Doc::new(V::R11);
    // Rotation, width, oblique, style, generation, alignment, the second
    // point and the vertical alignment.
    let mut text = e(
        7,
        cat(&[
            &r(&[1., 2., 0.5]),
            &counted("hi %%d"),
            &r(&[0.5, 0.7, 0.1]),
            &[1, 2, 1],
            &r(&[3., 4., 0., 0., -1.]),
            &[2],
        ]),
    );
    text.opts = 0x01FF;
    d.push(text);
    d.blocks.push((
        "B1",
        cat(&[
            &e(12, r(&[1., 2.])).bytes(V::R11),
            &E {
                kind: 15,
                rest: cat(&[
                    &r(&[0., 0., 0.2]),
                    &counted("def"),
                    &counted("Prompt?"),
                    &counted("TAG"),
                    &[2],
                ]),
                ..E::default()
            }
            .bytes(V::R11),
            &e(13, Vec::new()).bytes(V::R11),
        ]),
    ));
    let mut insert = e(
        14,
        cat(&[&0i16.to_le_bytes(), &r(&[5., 6., 2., 3., 0.5, 4.])]),
    );
    insert.rest.extend([2, 0, 3, 0]);
    insert.rest.extend(r(&[10., 20., 0., 0., 1.]));
    insert.opts = 0x01FF;
    insert.mode = 0x80;
    d.push(insert);
    let mut attrib = e(
        16,
        cat(&[
            &r(&[1., 1., 0.2]),
            &counted("val"),
            &counted("TAG"),
            &[1],
            &r(&[0.25]),
        ]),
    );
    attrib.opts = 0x02;
    d.push(attrib);
    d.push(e(17, vec![0; 4]));

    let drawing = d.read();
    assert!(drawing.warnings.is_empty(), "{:?}", drawing.warnings);
    let m = model(&drawing);
    assert_eq!(kinds(&drawing), ["TEXT", "INSERT"]);
    let EntityKind::Text(t) = &m[0].kind else {
        panic!()
    };
    assert_eq!((t.value.as_str(), t.height), ("hi %%d", 0.5));
    assert_eq!((t.rotation, t.width_factor, t.oblique), (0.5, 0.7, 0.1));
    assert_eq!((t.style.as_str(), t.generation), ("ROMAN", 2));
    assert_eq!((t.h_align, t.v_align), (HAlign::Center, VAlign::Middle));
    assert_eq!(t.alignment_point, Some(p(3., 4., 0.)));
    assert_eq!(t.plane.extrusion, p(0., 0., -1.));
    let EntityKind::Insert(i) = &m[1].kind else {
        panic!()
    };
    assert_eq!(i.block_name, "B1");
    assert_eq!(i.scale, p(2., 3., 4.));
    assert_eq!((i.rotation, i.columns, i.rows), (0.5, 2, 3));
    assert_eq!((i.column_spacing, i.row_spacing), (10., 20.));
    assert_eq!(i.extrusion, p(0., 0., 1.));
    let EntityKind::Attribute(a) = &i.attributes[0].kind else {
        panic!()
    };
    assert_eq!(
        (
            a.tag.as_str(),
            a.text.value.as_str(),
            a.flags,
            a.text.rotation
        ),
        ("TAG", "val", 1, 0.25)
    );
    let block = drawing.block("B1").expect("the block");
    assert_eq!(block.base_point, p(1., 2., 0.));
    let EntityKind::AttributeDefinition(a) = &block.entities[0].kind else {
        panic!()
    };
    assert_eq!((a.prompt.as_str(), a.flags), ("Prompt?", 2));
}

#[test]
fn r11_polylines_dimensions_and_viewports() {
    let mut d = Doc::new(V::R11);
    let mut poly = e(19, cat(&[&r(&[2.0]), &[1], &r(&[0.1, 0.2])]));
    poly.mode = 0x04;
    poly.opts = 0x07;
    d.push(poly);
    let mut vertex = e(20, r(&[4., 0., 0.5]));
    vertex.opts = 0x04;
    d.push(vertex);
    // A polyface's face has indexes and no location.
    let mut face = e(
        20,
        cat(&[&[128], &1i16.to_le_bytes(), &(-2i16).to_le_bytes()]),
    );
    face.opts = 0x4068;
    d.push(face);
    d.push(e(17, vec![0; 4]));
    d.blocks.push((
        "*D",
        cat(&[
            &e(12, r(&[0., 0.])).bytes(V::R11),
            &e(13, Vec::new()).bytes(V::R11),
        ]),
    ));
    let mut dim = e(
        23,
        cat(&[
            &0i16.to_le_bytes(),
            &r(&[1., 2., 3., 4., 5.]),
            &[1],
            &counted("24\""),
        ]),
    );
    dim.opts = 0x0106;
    dim.rest.extend(r(&[1.5]));
    d.push(dim);
    let mut extended = vec![0, 5];
    extended.extend(b"MVIEW");
    extended.extend([2, 0, 70, 16, 0]);
    extended.push(10);
    reals(&mut extended, &[1., 2., 3.]);
    extended.push(10);
    reals(&mut extended, &[0., 0., 1.]);
    for v in [0.0, 9.0, 4.0, 3.0] {
        extended.push(40);
        reals(&mut extended, &[v]);
    }
    let mut viewport = e(24, cat(&[&[1, 0], &r(&[5., 5., 0., 8., 6.]), &[2, 0]]));
    viewport.mode = 0x40;
    viewport.extra = 0x06;
    viewport.extended = extended;
    d.push(viewport);

    let drawing = d.read();
    assert!(drawing.warnings.is_empty(), "{:?}", drawing.warnings);
    let m = model(&drawing);
    assert_eq!(kinds(&drawing), ["POLYLINE", "DIMENSION"]);
    let EntityKind::Polyline(poly) = &m[0].kind else {
        panic!()
    };
    assert_eq!((poly.flags, poly.elevation), (1, 2.0));
    assert_eq!(
        (poly.default_start_width, poly.default_end_width),
        (0.1, 0.2)
    );
    assert_eq!(poly.vertices.len(), 2);
    assert_eq!(
        (poly.vertices[0].location, poly.vertices[0].bulge),
        (p(4., 0., 2.), 0.5)
    );
    assert_eq!(poly.vertices[1].indices, [1, -2, 0, 0]);
    assert_eq!(poly.vertices[1].location, p(0., 0., 0.));
    let EntityKind::Dimension(dim) = &m[1].kind else {
        panic!()
    };
    assert_eq!(dim.block_name, "*D0");
    assert_eq!(dim.definition_point, p(1., 2., 3.));
    assert_eq!(dim.text_midpoint, p(4., 5., 0.));
    assert_eq!(
        (dim.kind, dim.text.as_str(), dim.angle),
        (DimensionKind::Aligned, "24\"", 1.5)
    );
    let paper = drawing.blocks.iter().find(|b| b.is_paper_space()).unwrap();
    let EntityKind::Viewport(v) = &paper.entities[0].kind else {
        panic!()
    };
    assert_eq!(
        (v.center, v.width, v.height, v.id),
        (p(5., 5., 0.), 8., 6., 2)
    );
    assert_eq!((v.view_target, v.view_height), (p(1., 2., 3.), 9.0));
    assert_eq!(v.view_center, Vec2::new(4., 3.));
}

#[test]
fn before_r10_is_flat_and_r10_is_not() {
    for (version, coordinates) in [(V::R2_10, 2), (V::R9, 2), (V::R10, 3)] {
        let mut d = Doc::new(version);
        let points: &[f64] = if coordinates == 2 {
            &[1., 2., 4., 5.]
        } else {
            &[1., 2., 3., 4., 5., 6.]
        };
        let mut line = e(1, cat(&[&[1], &r(points)]));
        // A linetype index takes one byte.
        line.mode = 0x02;
        d.push(line);
        let mut dim = e(23, cat(&[&[0, 0], &r(&[1., 2.])]));
        if coordinates == 3 {
            dim.rest.extend(r(&[0.]));
        }
        dim.rest.extend(r(&[3., 4., 0.5, 0.5, 0.5]));
        dim.opts = 0x0E00;
        d.push(dim);
        d.blocks.push((
            "*X",
            cat(&[
                &e(12, r(&[0., 0.])).bytes(version),
                &e(13, Vec::new()).bytes(version),
            ]),
        ));

        let drawing = d.read();
        assert!(drawing.warnings.is_empty(), "{:?}", drawing.warnings);
        let EntityKind::Line(l) = &model(&drawing)[0].kind else {
            panic!()
        };
        let z = if coordinates == 3 { (3., 6.) } else { (0., 0.) };
        assert_eq!(l.start, p(1., 2., z.0));
        assert_eq!(model(&drawing)[0].linetype, "DASHED");
        let EntityKind::Dimension(dim) = &model(&drawing)[1].kind else {
            panic!()
        };
        assert_eq!(dim.definition_point, p(1., 2., 0.));
        assert_eq!(dim.text_midpoint, p(3., 4., 0.));
        assert_eq!(dim.insertion_scale, p(0.5, 0.5, 0.5));
        // Anonymous blocks get names of their own.
        assert_eq!(dim.block_name, "*X0");
    }
}

#[test]
fn jumps_are_followed_to_the_other_sections() {
    let mut d = Doc::new(V::R9);
    let line = |x: f64| e(1, r(&[x, 0., x, 1.])).bytes(V::R9);
    d.entities.extend(line(1.));
    d.entities.extend(jump(V::R9, 0x80, 0));
    let back = d.v.header_end() + d.entities.len();
    d.entities.extend(line(3.));
    d.extra.extend(line(2.));
    d.extra.extend(jump(V::R9, 0, back));
    let drawing = d.read();
    assert!(drawing.warnings.is_empty(), "{:?}", drawing.warnings);
    let xs: Vec<f64> = model(&drawing)
        .iter()
        .map(|e| match &e.kind {
            EntityKind::Line(l) => l.start.x,
            _ => panic!(),
        })
        .collect();
    assert_eq!(xs, [1., 2., 3.]);
}

#[test]
fn a_jump_into_a_loop_ends() {
    let mut d = Doc::new(V::R9);
    let start = d.v.header_end();
    d.entities.extend(e(1, r(&[0., 0., 1., 1.])).bytes(V::R9));
    d.entities.extend(jump(V::R9, 0, start));
    let drawing = d.read();
    assert!(model(&drawing).len() <= 2);
    assert!(
        drawing.warnings.iter().any(|w| w.message.contains("loop")),
        "{:?}",
        drawing.warnings
    );
}

#[test]
fn records_that_overlap_are_read_only_so_far() {
    let mut d = Doc::new(V::R9);
    let start = d.v.header_end();
    // Erased records, each inside the first and ending at a later jump, which
    // leads to the next: no jump is met twice, but the same bytes are read
    // once for each.
    let (jumps, big) = (20, 400);
    let mut entities = vec![0u8; big];
    for k in 0..jumps {
        let end = if k == 0 { big } else { big + 8 * k };
        entities[4 * k..4 * k + 4].copy_from_slice(&record_head(end - 4 * k));
    }
    for k in 0..jumps {
        entities.extend(jump(V::R9, 0, start + 4 * (k + 1).min(jumps - 1)));
    }
    d.entities = entities;
    let drawing = d.read();
    assert!(
        drawing
            .warnings
            .iter()
            .any(|w| w.message.contains("already read")),
        "{:?}",
        drawing.warnings
    );
}

/// The first four bytes of an erased record of `len` bytes.
fn record_head(len: usize) -> [u8; 4] {
    let len = (len as u16).to_le_bytes();
    [0x81, 0, len[0], len[1]]
}

#[test]
fn header_tables_and_code_page() {
    let mut d = Doc::new(V::R11);
    d.variables = vec![
        (0x5E, r(&[1., 2., 3.])),
        (0x132, r(&[2.5])),
        (0x14A, vec![1, 0]),
        (0x3F9, vec![29, 0]),
        (0x631, vec![0, 0]),
    ];
    // Windows-1251's first capital.
    let mut text = e(7, cat(&[&r(&[0., 0., 1.]), &[1, 0, 0xC0]]));
    text.layer = 2;
    d.push(text);
    let drawing = d.read();
    let h = &drawing.header;
    assert_eq!((h.version, h.acadver.as_str()), (Version::R12, "AC1009"));
    assert_eq!((h.insbase, h.ltscale), (p(1., 2., 3.), 2.5));
    assert_eq!((h.clayer.as_str(), h.tilemode), ("RED", false));
    let off = drawing.layers.iter().find(|l| l.name == "OFF").unwrap();
    assert_eq!((off.off, off.color), (true, Color::Index(3)));
    let red = drawing.layers.iter().find(|l| l.name == "RED").unwrap();
    assert_eq!(red.linetype, "DASHED");
    assert_eq!(drawing.linetypes[1].elements.len(), 2);
    assert_eq!(drawing.text_styles[1].font_file, "romans");
    let EntityKind::Text(t) = &model(&drawing)[0].kind else {
        panic!()
    };
    assert_eq!(t.value, "\u{410}");
}

#[test]
fn damage_is_said() {
    let mut d = Doc::new(V::R11);
    d.push(e(1, r(&[0., 0., 0., 1., 1., 0.])));
    let good = d.build();
    let mut bad = good.clone();
    bad[d.v.header_end() + 9] ^= 1;
    let drawing = read_dwg(&bad).expect("reads");
    assert!(
        drawing.warnings.iter().any(|w| w.message.contains("CRC")),
        "{:?}",
        drawing.warnings
    );
    // A record shorter than its fields, and one that is no record.
    let mut short = Doc::new(V::R9);
    short.push(e(3, r(&[1.])));
    short.entities.extend([1, 0, 2, 0]);
    let drawing = short.read();
    let messages: Vec<_> = drawing
        .warnings
        .iter()
        .map(|w| w.message.as_str())
        .collect();
    assert!(
        messages.iter().any(|m| m.contains("shorter")),
        "{messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("no record")),
        "{messages:?}"
    );
}

#[test]
fn every_truncation_reads_or_refuses() {
    let mut d = Doc::new(V::R11);
    d.blocks.push((
        "B1",
        cat(&[
            &e(12, r(&[0., 0.])).bytes(V::R11),
            &e(1, r(&[0., 0., 0., 1., 1., 0.])).bytes(V::R11),
            &e(13, Vec::new()).bytes(V::R11),
        ]),
    ));
    d.push(e(14, cat(&[&[0, 0], &r(&[1., 1.])])));
    d.push(e(7, cat(&[&r(&[0., 0., 1.]), &counted("abc")])));
    d.entities.extend(jump(V::R11, 0x80, 0));
    let back = d.v.header_end() + d.entities.len();
    d.extra
        .extend(e(1, r(&[0., 0., 0., 1., 1., 0.])).bytes(V::R11));
    d.extra.extend(jump(V::R11, 0, back));
    let bytes = d.build();
    assert_eq!(model(&read_dwg(&bytes).expect("reads")).len(), 3);
    for cut in 0..bytes.len() {
        let _ = read_dwg(&bytes[..cut]);
    }
    for at in 0..bytes.len() {
        for flip in [0x01, 0x80, 0xFF] {
            let mut b = bytes.clone();
            b[at] ^= flip;
            let _ = read_dwg(&b);
        }
    }
}

#[test]
fn limits_hold() {
    let mut d = Doc::new(V::R9);
    for _ in 0..10 {
        d.push(e(1, r(&[0., 0., 1., 1.])));
    }
    let limits = Limits {
        max_entities: 4,
        ..Limits::default()
    };
    let drawing = read_dwg_with(&d.build(), &limits).expect("reads");
    assert_eq!(model(&drawing).len(), 4);
    assert!(drawing.limit_reached.is_some());
}

/// `EXAV_DEBUG_WRITE_SEEDS=$PWD/fuzz/seeds/cad_dwg cargo test -p
/// exav-render --features dwg --lib write_the_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "writes the committed fuzz seeds"]
fn write_the_fuzz_seeds() {
    let dir = std::env::var("EXAV_DEBUG_WRITE_SEEDS")
        .expect("EXAV_DEBUG_WRITE_SEEDS names the directory");
    std::fs::create_dir_all(&dir).expect("directory");
    for (v, name) in [
        (V::R2_10, "r2_10"),
        (V::R9, "r9"),
        (V::R10, "r10"),
        (V::R11, "r11"),
    ] {
        let mut d = Doc::new(v);
        let flat = v == V::R2_10 || v == V::R9;
        let line: &[f64] = if flat {
            &[0., 0., 1., 1.]
        } else {
            &[0., 0., 0., 1., 1., 0.]
        };
        let block = [
            e(12, r(&[0., 0.])),
            e(1, r(line)),
            e(3, r(&[1., 1., 2.])),
            e(13, Vec::new()),
        ];
        d.blocks
            .push(("B1", block.iter().flat_map(|e| e.bytes(v)).collect()));
        let mut insert = e(14, cat(&[&[0, 0], &r(&[1., 1.])]));
        insert.mode = 0x80;
        d.push(insert);
        let mut attrib = e(
            16,
            cat(&[&r(&[1., 1., 0.2]), &counted("val"), &counted("T"), &[0]]),
        );
        attrib.opts = 0;
        d.push(attrib);
        d.push(e(17, vec![0; 4]));
        d.push(e(7, cat(&[&r(&[0., 0., 1.]), &counted("old text")])));
        let mut poly = e(19, Vec::new());
        poly.opts = 0;
        d.push(poly);
        d.push(e(20, r(&[0., 0.])));
        d.push(e(20, r(&[2., 2.])));
        d.push(e(17, vec![0; 4]));
        d.push(e(8, r(&[1., 2., 4., 0.25, 1.5])));
        d.entities.extend(jump(v, 0x80, 0));
        let back = v.header_end() + d.entities.len();
        d.extra.extend(e(1, r(line)).bytes(v));
        d.extra.extend(jump(v, 0, back));
        let bytes = d.build();
        assert!(
            read_dwg(&bytes).expect("reads").warnings.is_empty(),
            "{name}"
        );
        std::fs::write(format!("{dir}/{name}.dwg"), bytes).expect("written");
    }
}

#[test]
fn versions_not_read_are_refused_by_name() {
    let mut bytes = Doc::new(V::R11).build();
    for id in ["AC1.50", "AC1010"] {
        bytes[..6].copy_from_slice(id.as_bytes());
        assert_eq!(
            read_dwg(&bytes).err(),
            Some(Error::Unsupported(id.to_string()))
        );
    }
}
