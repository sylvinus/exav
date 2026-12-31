//! The entity records: what the fields of each type say. Past the common
//! fields, the options word says which of the type's own follow.

use std::collections::HashMap;

use exav_unpack::dwg::pre_r13::*;
use exav_unpack::dxf::{Tag, Value};

use super::super::super::dxf::{self, Ctx};
use super::super::super::model::*;
use super::{Tables, string};

/// Says a fault of the file.
pub(super) fn warn(ctx: &mut Ctx<'_>, p: Problem) {
    let kind = match p.damage {
        Damage::Truncated => WarningKind::Truncated,
        Damage::Malformed => WarningKind::Malformed,
    };
    ctx.warn(kind, p.why);
}

/// The fields that are read as the model's values.
trait Read {
    fn vec2(&mut self) -> Vec3;
    fn vec3(&mut self) -> Vec3;
    fn string(&mut self, ctx: &mut Ctx<'_>) -> String;
}

impl Read for Fields<'_> {
    fn vec2(&mut self) -> Vec3 {
        let x = self.f64();
        let y = self.f64();
        Vec3::new(x, y, 0.0)
    }

    fn vec3(&mut self) -> Vec3 {
        let x = self.f64();
        let y = self.f64();
        let z = self.f64();
        Vec3::new(x, y, z)
    }

    fn string(&mut self, ctx: &mut Ctx<'_>) -> String {
        string(self.text(), ctx)
    }
}

/// An insert or polyline waiting for the records that follow it.
struct Current {
    entity: Entity,
    /// Within the entity limit.
    counted: bool,
    /// A polyline's, which its vertices have when they state none.
    elevation: f64,
}

/// What the walk hands over, made into entities and blocks.
pub(super) struct Sink<'a, 'f, 'c, 'l> {
    file: &'f File<'a>,
    tables: &'f Tables,
    ctx: &'c mut Ctx<'l>,
    entities: &'c mut Vec<Entity>,
    /// The open block: its offset in the block section, itself, its entities.
    block: Option<(usize, Block, Vec<Entity>)>,
    definitions: HashMap<usize, Block>,
    current: Option<Current>,
    short_records: usize,
}

impl<'a> Records<'a> for Sink<'a, '_, '_, '_> {
    fn problem(&mut self, problem: Problem) {
        warn(self.ctx, problem);
    }

    fn entity(&mut self, r: Record<'a>) {
        let counted = self.ctx.count_entity();
        self.ctx.start_record();
        // Past the limit the followers are still read, so that they are not
        // taken for entities of their own.
        let (mut e, c, mut f) = self.common(r);
        e.kind = self.kind(r, &c, &mut f);
        if f.short {
            self.short_records += 1;
        }
        self.current = Some(Current {
            entity: e,
            counted,
            elevation: c.elevation.unwrap_or(0.0),
        });
    }

    fn attribute(&mut self, r: Record<'a>) {
        if !self.ctx.count_entity() {
            return;
        }
        self.ctx.start_record();
        let (mut a, c, mut f) = self.common(r);
        a.kind = self.kind(r, &c, &mut f);
        if f.short {
            self.short_records += 1;
        }
        if let Some(current) = &mut self.current
            && let EntityKind::Insert(i) = &mut current.entity.kind
            && self.ctx.room(i.attributes.len())
        {
            i.attributes.push(a);
        }
    }

    fn vertices(&mut self) {
        self.ctx.start_record();
    }

    fn vertex(&mut self, r: Record<'a>) {
        let (own, c, mut f) = self.common(r);
        let elevation = self.current.as_ref().map_or(0.0, |c| c.elevation);
        let v = vertex(&own, &c, &mut f, elevation);
        if f.short {
            self.short_records += 1;
        }
        if let Some(current) = &mut self.current
            && let EntityKind::Polyline(p) = &mut current.entity.kind
            && self.ctx.room(p.vertices.len())
        {
            p.vertices.push(v);
        }
    }

    fn entity_end(&mut self) {
        let Some(current) = self.current.take() else {
            return;
        };
        if current.counted {
            match &mut self.block {
                Some((_, _, entities)) => entities.push(current.entity),
                None => self.entities.push(current.entity),
            }
        }
    }

    fn block(&mut self, r: Record<'a>, offset: usize) {
        let (e, c, mut f) = self.common(r);
        let mut b = Block {
            handle: e.handle,
            layer: e.layer,
            explodable: true,
            scalable: true,
            base_point: f.vec2(),
            ..Block::default()
        };
        // R11 names the file of an external reference here. The block's name
        // is its table record's.
        if let Some(path) = Record::xref_path(self.file, &c, &mut f) {
            b.xref_path = string(path, self.ctx);
            b.flags |= 4;
        }
        self.block = Some((offset, b, Vec::new()));
    }

    fn block_end(&mut self, end: Option<Record<'a>>) {
        let end = end.map(|r| self.common(r).0.handle);
        let Some((offset, mut block, mut entities)) = self.block.take() else {
            return;
        };
        if let Some(handle) = end {
            block.end_handle = handle;
        }
        // The paper flag places an entity of the entities section only; a
        // paper-space block's are marked when the drawing is put together.
        for e in &mut entities {
            e.paper_space = false;
            if let EntityKind::Insert(i) = &mut e.kind {
                for a in &mut i.attributes {
                    a.paper_space = false;
                }
            }
        }
        block.entities = entities;
        self.definitions.insert(offset, block);
    }
}

impl<'a, 'f, 'c, 'l> Sink<'a, 'f, 'c, 'l> {
    pub fn new(
        file: &'f File<'a>,
        tables: &'f Tables,
        ctx: &'c mut Ctx<'l>,
        entities: &'c mut Vec<Entity>,
    ) -> Self {
        Sink {
            file,
            tables,
            ctx,
            entities,
            block: None,
            definitions: HashMap::new(),
            current: None,
            short_records: 0,
        }
    }

    /// Say what the records did not hold, and give the block definitions by
    /// the offset of each BLOCK record in the block section.
    pub fn finish(self, crc_failures: usize) -> HashMap<usize, Block> {
        if crc_failures > 0 {
            self.ctx.warn(
                WarningKind::Malformed,
                format!("{crc_failures} entities fail their CRC"),
            );
        }
        if self.short_records > 0 {
            self.ctx.warn(
                WarningKind::Malformed,
                format!(
                    "{} entities are shorter than their fields",
                    self.short_records
                ),
            );
        }
        self.definitions
    }

    /// The common fields: the entity so far, what else they said, and the
    /// type's own fields to read.
    fn common(&self, r: Record<'a>) -> (Entity, Common<'a>, Fields<'a>) {
        let (c, f) = r.common(self.file);
        let mut e = Entity::default();
        if let Some(n) = usize::try_from(c.layer)
            .ok()
            .and_then(|i| self.tables.layers.get(i))
        {
            e.layer.clone_from(n);
        }
        e.paper_space = c.paper_space;
        if let Some(color) = c.color {
            e.color = Color::from_aci(i64::from(color));
        }
        if let Some(index) = c.linetype {
            e.linetype = match usize::try_from(index)
                .ok()
                .and_then(|i| self.tables.linetypes.get(i))
            {
                Some(n) => n.clone(),
                // ByBlock is 32766 (R11), and all ones in one byte before.
                None if index == if self.file.r11 { 0x7FFE } else { -1 } => "BYBLOCK".to_string(),
                None => "BYLAYER".to_string(),
            };
        }
        e.handle = Handle(c.handle);
        (e, c, f)
    }

    fn name(&self, names: &[String], index: i16) -> Option<String> {
        usize::try_from(index)
            .ok()
            .and_then(|i| names.get(i))
            .cloned()
    }

    fn block_name(&self, index: i16) -> String {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.tables.blocks.get(i))
            .map_or_else(String::new, |(n, _)| n.clone())
    }

    fn kind(&mut self, r: Record<'a>, c: &Common<'a>, f: &mut Fields<'a>) -> EntityKind {
        let z = c.elevation.unwrap_or(0.0);
        let mut plane = Plane {
            thickness: c.thickness,
            ..Plane::default()
        };
        let flat = r.mode & HAS_ELEVATION != 0;
        let at_z = |p: Vec3| Vec3::new(p.x, p.y, z);
        // A line's or point's: two coordinates when the mode says so, and
        // always before R10. A face's: by the mode.
        let flat = flat || !self.file.r10 && matches!(r.kind, LINE | POINT);
        let point = |f: &mut Fields<'a>| if flat { f.vec2() } else { f.vec3() };
        match r.kind {
            LINE | LINE3D => {
                let (start, end) = if r.kind == LINE {
                    (point(f), point(f))
                } else {
                    (f.vec3(), f.vec3())
                };
                if c.has(0) {
                    plane.extrusion = f.vec3();
                }
                EntityKind::Line(Line { start, end, plane })
            }
            POINT => {
                let location = point(f);
                if c.has(0) {
                    plane.extrusion = f.vec3();
                }
                let x_axis_angle = if c.has(1) { f.f64() } else { 0.0 };
                EntityKind::Point(Point {
                    location,
                    x_axis_angle,
                    plane,
                })
            }
            CIRCLE => {
                let center = at_z(f.vec2());
                let radius = f.f64();
                if c.has(0) {
                    plane.extrusion = f.vec3();
                }
                EntityKind::Circle(Circle {
                    center,
                    radius,
                    plane,
                })
            }
            ARC => {
                let center = at_z(f.vec2());
                let radius = f.f64();
                let start_angle = f.f64();
                let end_angle = f.f64();
                if c.has(0) {
                    plane.extrusion = f.vec3();
                }
                EntityKind::Arc(Arc {
                    center,
                    radius,
                    start_angle,
                    end_angle,
                    plane,
                })
            }
            SHAPE => {
                let insertion = at_z(f.vec2());
                let size = f.f64();
                f.u8();
                let mut s = Shape {
                    insertion,
                    size,
                    plane,
                    ..Shape::default()
                };
                if c.has(0) {
                    s.rotation = f.f64();
                }
                if c.has(1) {
                    f.u8();
                }
                if c.has(2) {
                    s.width_factor = f.f64();
                }
                if c.has(3) {
                    s.oblique = f.f64();
                }
                EntityKind::Shape(s)
            }
            TEXT => {
                let insertion = at_z(f.vec2());
                let mut t = Text {
                    insertion,
                    height: f.f64(),
                    value: f.string(self.ctx),
                    plane,
                    ..Text::default()
                };
                self.text_options(c, f, &mut t, 0, z);
                EntityKind::Text(Box::new(t))
            }
            ATTDEF | ATTRIB => {
                let insertion = at_z(f.vec2());
                let height = f.f64();
                let value = f.string(self.ctx);
                let prompt = if r.kind == ATTDEF {
                    f.string(self.ctx)
                } else {
                    String::new()
                };
                let tag = f.string(self.ctx);
                let flags = i16::from(f.u8());
                let mut t = Text {
                    insertion,
                    height,
                    value,
                    plane,
                    ..Text::default()
                };
                self.text_options(c, f, &mut t, 1, z);
                let a = Box::new(Attribute {
                    text: t,
                    tag,
                    prompt,
                    flags,
                    ..Attribute::default()
                });
                if r.kind == ATTDEF {
                    EntityKind::AttributeDefinition(a)
                } else {
                    EntityKind::Attribute(a)
                }
            }
            SOLID | TRACE => {
                let mut q = Quad {
                    plane,
                    ..Quad::default()
                };
                for corner in &mut q.corners {
                    *corner = at_z(f.vec2());
                }
                if c.has(0) {
                    q.plane.extrusion = f.vec3();
                }
                if r.kind == SOLID {
                    EntityKind::Solid(q)
                } else {
                    EntityKind::Trace(q)
                }
            }
            FACE3D => {
                let mut face = Face3D::default();
                for corner in &mut face.corners {
                    *corner = point(f);
                }
                if c.has(0) {
                    face.invisible_edges = f.i16() & 0x0F;
                }
                EntityKind::Face3D(face)
            }
            INSERT => {
                let block_name = self.block_name(f.i16());
                let mut i = Insert {
                    block_name,
                    insertion: at_z(f.vec2()),
                    ..Insert::default()
                };
                if c.has(0) {
                    i.scale.x = f.f64();
                }
                if c.has(1) {
                    i.scale.y = f.f64();
                }
                if c.has(2) {
                    i.rotation = f.f64();
                }
                if c.has(3) {
                    i.scale.z = f.f64();
                }
                if c.has(4) {
                    i.columns = f.u16();
                }
                if c.has(5) {
                    i.rows = f.u16();
                }
                if c.has(6) {
                    i.column_spacing = f.f64();
                }
                if c.has(7) {
                    i.row_spacing = f.f64();
                }
                if c.has(8) {
                    i.extrusion = f.vec3();
                }
                EntityKind::Insert(Box::new(i))
            }
            POLYLINE => {
                let mut p = Polyline {
                    elevation: z,
                    plane,
                    ..Polyline::default()
                };
                if c.has(0) {
                    p.flags = i16::from(f.u8());
                }
                if c.has(1) {
                    p.default_start_width = f.f64();
                }
                if c.has(2) {
                    p.default_end_width = f.f64();
                }
                if c.has(3) {
                    p.plane.extrusion = f.vec3();
                }
                if c.has(4) {
                    p.m_count = f.i16();
                }
                if c.has(5) {
                    p.n_count = f.i16();
                }
                if c.has(6) {
                    p.m_density = f.i16();
                }
                if c.has(7) {
                    p.n_density = f.i16();
                }
                if c.has(8) {
                    p.curve_type = f.i16();
                }
                EntityKind::Polyline(p)
            }
            DIMENSION => EntityKind::Dimension(Box::new(self.dimension(r, c, f))),
            VIEWPORT => EntityKind::Viewport(Box::new(viewport(c, f, self.ctx))),
            other => {
                let name = match other {
                    REPEAT => "REPEAT".to_string(),
                    ENDREP => "ENDREP".to_string(),
                    n => format!("type {n}"),
                };
                EntityKind::Unknown(Unknown {
                    type_name: name,
                    graphics: None,
                })
            }
        }
    }

    /// The optional fields of a text, from option bit `first` on.
    fn text_options(&self, c: &Common<'_>, f: &mut Fields<'a>, t: &mut Text, first: u32, z: f64) {
        if c.has(first) {
            t.rotation = f.f64();
        }
        if c.has(first + 1) {
            t.width_factor = f.f64();
        }
        if c.has(first + 2) {
            t.oblique = f.f64();
        }
        let style = if c.has(first + 3) {
            i16::from(f.u8())
        } else {
            0
        };
        if let Some(n) = self.name(&self.tables.styles, style) {
            t.style = n;
        }
        if c.has(first + 4) {
            t.generation = i16::from(f.u8());
        }
        if c.has(first + 5) {
            t.h_align = HAlign::from_code(i64::from(f.u8()));
        }
        if c.has(first + 6) {
            let p = f.vec2();
            t.alignment_point = Some(Vec3::new(p.x, p.y, z));
        }
        if self.file.r10 && c.has(first + 7) {
            t.plane.extrusion = f.vec3();
        }
        if self.file.r11 && c.has(first + 8) {
            t.v_align = VAlign::from_code(i64::from(f.u8()));
        }
    }

    fn dimension(&mut self, r: Record<'a>, c: &Common<'_>, f: &mut Fields<'a>) -> Dimension {
        let block_name = self.block_name(f.i16());
        let flat = !self.file.r10;
        let point = |f: &mut Fields<'a>| if flat { f.vec2() } else { f.vec3() };
        let mut d = Dimension {
            block_name,
            definition_point: point(f),
            text_midpoint: f.vec2(),
            ..Dimension::default()
        };
        if c.has(0) {
            d.insertion_point = f.vec2();
        }
        if c.has(1) {
            d.flags = i16::from(f.u8());
            d.kind = DimensionKind::from_code(i64::from(d.flags));
        }
        if c.has(2) {
            d.text = f.string(self.ctx);
        }
        if c.has(3) {
            d.point13 = point(f);
        }
        if c.has(4) {
            d.point14 = point(f);
        }
        if c.has(5) {
            d.point15 = point(f);
        }
        if c.has(6) {
            d.point16 = if self.file.r11 { f.vec2() } else { point(f) };
        }
        if c.has(7) {
            d.leader_length = f.f64();
        }
        if r.mode & HAS_ELEVATION != 0 && c.has(7) && self.file.r11 {
            f.f64();
        }
        if c.has(8) {
            d.angle = f.f64();
        }
        if self.file.r11 {
            if c.has(10) {
                d.text_rotation = f.f64();
            }
            if c.has(14) {
                d.extrusion = f.vec3();
            }
            if c.has(15)
                && let Some(n) = self.name(&self.tables.dim_styles, f.i16())
            {
                d.style = n;
            }
        } else {
            // Before R11 the block is inserted at a scale of its own.
            if c.has(9) {
                d.insertion_scale.x = f.f64();
            }
            if c.has(10) {
                d.insertion_scale.y = f.f64();
            }
            if c.has(11) {
                d.insertion_scale.z = f.f64();
            }
        }
        d
    }
}

fn vertex(own: &Entity, c: &Common<'_>, f: &mut Fields<'_>, elevation: f64) -> Vertex {
    let mut v = Vertex {
        handle: own.handle,
        ..Vertex::default()
    };
    // Bit 14: a face of a polyface, which has no location.
    if !c.has(14) {
        let p = f.vec2();
        v.location = Vec3::new(p.x, p.y, c.elevation.unwrap_or(elevation));
    }
    if c.has(0) {
        v.start_width = f.f64();
    }
    if c.has(1) {
        v.end_width = f.f64();
    }
    if c.has(2) {
        v.bulge = f.f64();
    }
    if c.has(3) {
        v.flags = i16::from(f.u8());
    }
    if c.has(4) {
        v.tangent = f.f64();
    }
    for (i, slot) in v.indices.iter_mut().enumerate() {
        if c.has(5 + i as u32) {
            *slot = i32::from(f.i16());
        }
    }
    v
}

fn viewport(c: &Common<'_>, f: &mut Fields<'_>, ctx: &mut Ctx<'_>) -> Viewport {
    let mut v = Viewport {
        center: f.vec3(),
        width: f.f64(),
        height: f.f64(),
        id: f.i16(),
        ..Viewport::default()
    };
    v.status = v.id;
    let tags = extended_tags(c.extended, ctx);
    dxf::r12_viewport(&mut v, &tags, ctx);
    v
}

/// R11's extended data as DXF groups 1000 to 1071, which the DXF reader
/// reads: each item a code (the group less 1000) and its value.
fn extended_tags<'a>(data: &'a [u8], ctx: &mut Ctx<'_>) -> Vec<Tag<'a>> {
    let mut tags = Vec::new();
    let mut f = Fields::new(data);
    while f.at < data.len() && !f.short && ctx.room(tags.len()) {
        let code = i32::from(f.u8());
        let group = 1000 + code;
        let value = match code {
            0 | 4 => {
                let len = usize::from(f.u8());
                Value::Text(f.take(len))
            }
            1 | 3 => Value::Int(i64::from(f.i16())),
            2 => Value::Text(if f.u8() == 0 { b"{" } else { b"}" }),
            5 => {
                f.take(8);
                Value::Int(0)
            }
            10..=13 => {
                for group in [group, group + 10, group + 20] {
                    tags.push(Tag {
                        code: group,
                        value: Value::Double(f.f64()),
                    });
                }
                continue;
            }
            40..=42 => Value::Double(f.f64()),
            70 => Value::Int(i64::from(f.i16())),
            71 => Value::Int(i64::from(f.u32() as i32)),
            _ => break,
        };
        tags.push(Tag { code: group, value });
    }
    tags
}
