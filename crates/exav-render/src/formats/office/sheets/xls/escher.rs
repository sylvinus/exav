//! Office Drawing ([MS-ODRAW]) in XLS: the workbook's picture store
//! (MSODRAWINGGROUP) and each sheet's shapes (MSODRAWING), matched with the
//! OBJ records that follow them, as pictures, charts and shapes. The records
//! are read by `exav_unpack::officeart`.

use super::sheet::{Obj, biff_anchor};
use super::stream::Rec;
use super::{Globals, chart};
use crate::formats::office::common::bytes::Cur;
use crate::formats::office::sheets::error::Result;
use crate::formats::office::sheets::geom::Grid;
use crate::formats::office::sheets::limits::Budget;
use crate::formats::office::sheets::model::*;
use exav_unpack::officeart::{self as oa, OShape, Prop, Props};

pub(crate) use oa::Blip;

/// Pictures of the store, in order (a shape's `pib` is 1-based in it).
pub(crate) fn blips(d: &[u8], max_metafile: u64) -> Vec<Blip> {
    let mut out = Vec::new();
    for dgg in oa::Children::new(d).filter(|r| r.typ == oa::DGG_CONTAINER) {
        for pic in oa::blip_records(&dgg, &[]) {
            out.push(
                pic.and_then(|r| oa::blip(&r, max_metafile))
                    .unwrap_or(Blip {
                        ext: "bin",
                        data: vec![],
                    }),
            );
            if out.len() >= oa::MAX_ENTRIES {
                return out;
            }
        }
    }
    out
}

/// One shape of a sheet's drawing.
pub(crate) struct EShape {
    spt: u16,
    flags: u32,
    /// Has client data: an OBJ record follows it.
    client: bool,
    anchor: Option<[u16; 8]>,
    /// In its group's coordinates.
    child: Option<[i32; 4]>,
    /// A group's own coordinate system.
    group_rect: Option<[i32; 4]>,
    props: Props<'static>,
    /// The group shape this one belongs to.
    parent: Option<usize>,
}

impl EShape {
    fn prop(&self, id: u16) -> Option<u32> {
        self.props.get(id)
    }

    fn bool_prop(&self, id: u16, bit: u32) -> Option<bool> {
        self.props.flag(id, bit)
    }
}

/// An Excel ClientAnchor: flags, then the column, its offset, the row and its
/// offset of two corners, in 16 bit words.
fn client_anchor(d: &[u8]) -> Option<[u16; 8]> {
    let mut c = Cur::new(d);
    c.u16();
    let mut v = [0u16; 8];
    for x in &mut v {
        *x = c.u16();
    }
    (!c.short).then_some(v)
}

fn eshape(s: &OShape, parent: Option<usize>) -> EShape {
    EShape {
        spt: s.spt,
        flags: s.flags,
        client: s.client_data.is_some(),
        anchor: s.client_anchor.and_then(client_anchor),
        child: s.child,
        group_rect: s.group,
        props: Props(
            s.props
                .0
                .iter()
                .map(|p| Prop {
                    id: p.id,
                    value: p.value,
                    complex: None,
                })
                .collect(),
        ),
        parent,
    }
}

/// `s` and the shapes of its group after it, each with the index of the group
/// shape it belongs to.
fn flatten(s: &OShape, parent: Option<usize>, out: &mut Vec<EShape>) {
    if out.len() >= oa::MAX_ENTRIES {
        return;
    }
    let me = out.len();
    out.push(eshape(s, parent));
    for k in &s.children {
        flatten(k, Some(me), out);
    }
}

/// The shapes of a sheet's drawing, in order.
pub(crate) fn shapes(d: &[u8]) -> Vec<EShape> {
    let mut out = vec![];
    for rec in oa::Children::new(d) {
        match rec.typ {
            oa::DG_CONTAINER => {
                for k in rec.children().filter(|k| k.typ == oa::SPGR_CONTAINER) {
                    flatten(&oa::group(&k, 0), None, &mut out);
                }
            }
            oa::SPGR_CONTAINER => flatten(&oa::group(&rec, 0), None, &mut out),
            oa::SP_CONTAINER => out.push(eshape(&oa::sp_container(&rec), None)),
            _ => {}
        }
    }
    out
}

/// An OfficeArtCOLORREF: RGB, or an index into the workbook's palette.
fn colorref(g: &Globals, v: u32) -> Option<Rgb> {
    let flags = (v >> 24) as u8;
    if flags & 0x08 != 0 {
        return g.color((v & 0xFF) as u16);
    }
    if flags & 0x10 != 0 {
        return None;
    }
    Some((v & 0xFF) << 16 | (v & 0xFF00) | (v >> 16) & 0xFF)
}

fn preset(spt: u16, obj: u16) -> Option<&'static str> {
    Some(match spt {
        1 | 202 | 75 | 109 => "rect",
        2 => "roundRect",
        3 => "ellipse",
        4 | 110 => "diamond",
        5 => "triangle",
        6 => "rtTriangle",
        7 => "parallelogram",
        8 => "trapezoid",
        9 => "hexagon",
        10 => "octagon",
        11 => "plus",
        12 => "star5",
        13 => "rightArrow",
        15 => "homePlate",
        16 => "cube",
        19 => "arc",
        20 => "line",
        22 => "can",
        23 => "donut",
        32 => "straightConnector1",
        56 => "flowChartTerminator",
        66 => "leftArrow",
        67 => "downArrow",
        68 => "upArrow",
        96 => "smileyFace",
        _ => match obj {
            1 => "line",
            2 | 6 => "rect",
            3 => "ellipse",
            4 => "arc",
            _ => "rect",
        },
    })
}

/// Pictures, charts and shapes of a sheet, from its drawing's shapes and
/// the OBJ records matched to them in order.
pub(crate) fn place(
    g: &mut Globals,
    wb: &mut Workbook,
    sheet: &mut Sheet,
    budget: &mut Budget,
    shapes: &[EShape],
    objs: &[Obj],
    recs: &[Rec],
) -> Result<()> {
    if g.book.ver < 8 {
        // BIFF5: no drawing; the objects carry their anchors.
        for o in objs {
            let Some(a) = o.anchor else { continue };
            if matches!(o.kind, 1..=4 | 6) {
                let mut s = Shape::new(a, preset(0, o.kind).unwrap_or("rect"));
                s.fill = (o.kind != 1).then_some(0xFFFFFF);
                s.line = Some(0);
                s.text.text = o.text.clone().unwrap_or_default();
                s.name = format!("Shape {}", o.id.get());
                sheet.shapes.push(s);
            }
        }
        return Ok(());
    }
    let client: Vec<usize> = (0..shapes.len()).filter(|&i| shapes[i].client).collect();
    // Group shapes in pixels, for their children.
    let grid = Grid::for_anchors(
        sheet,
        shapes.iter().filter_map(|s| s.anchor.map(biff_anchor)),
    );
    let anchors: Vec<Option<Anchor>> = client
        .iter()
        .map(|&si| match (shapes[si].anchor, shapes[si].parent) {
            (Some(a), _) => Some(biff_anchor(a)),
            (None, Some(_)) => rect(sheet, &grid, shapes, si, 0)
                .map(|(x0, y0, x1, y1)| grid.anchor(sheet, x0, y0, x1, y1)),
            _ => None,
        })
        .collect();
    for (k, &si) in client.iter().enumerate() {
        let Some(o) = objs.get(k) else { break };
        let s = &shapes[si];
        let Some(anchor) = anchors[k] else { continue };
        match o.kind {
            8 => {
                let Some(pib) = s.prop(0x0104) else { continue };
                let Some(b) = g.blips.get((pib as usize).wrapping_sub(1)) else {
                    continue;
                };
                if b.data.is_empty() {
                    continue;
                }
                budget.alloc(b.data.len() as u64)?;
                sheet.images.push(Image {
                    anchor,
                    ext: b.ext,
                    data: b.data.clone(),
                    name: format!("Picture {}", sheet.images.len() + 1),
                });
            }
            5 => {
                if let Some((a, b)) = o.chart
                    && let Some(ch) = chart::read_chart(g, &recs[a..b], Some(anchor), wb)
                {
                    sheet.charts.push(ch);
                }
            }
            1 | 2 | 3 | 4 | 6 | 9 | 30 => {
                if s.flags & 0x08 != 0 {
                    continue;
                }
                let geom = preset(s.spt, o.kind).unwrap_or("rect");
                let mut shp = Shape::new(anchor, geom);
                let filled = s.bool_prop(0x01BF, 4).unwrap_or(true);
                let lined = s.bool_prop(0x01FF, 3).unwrap_or(true);
                if filled && geom != "line" {
                    shp.fill = Some(
                        s.prop(0x0181)
                            .map_or(Some(0xFFFFFF), |v| colorref(g, v))
                            .unwrap_or(0xFFFFFF),
                    );
                }
                if lined {
                    shp.line = Some(
                        s.prop(0x01C0)
                            .map_or(Some(0), |v| colorref(g, v))
                            .unwrap_or(0),
                    );
                    shp.line_width = s.prop(0x01CB).map(i64::from);
                }
                shp.line_dash = match s.prop(0x01CE) {
                    Some(1) => Some("dash"),
                    Some(2) => Some("dot"),
                    Some(3) => Some("dashDot"),
                    Some(4) => Some("lgDashDotDot"),
                    Some(5..=10) => Some("sysDash"),
                    _ => None,
                };
                shp.head_arrow = s.prop(0x01D0).is_some_and(|v| v != 0);
                shp.tail_arrow = s.prop(0x01D1).is_some_and(|v| v != 0);
                shp.rotation = s
                    .prop(0x0004)
                    .map_or(0.0, |v| f64::from(v as i32) / 65536.0);
                shp.flip_h = s.flags & 0x40 != 0;
                shp.flip_v = s.flags & 0x80 != 0;
                shp.text.text = o.text.clone().unwrap_or_default();
                shp.name = format!("Shape {}", o.id.get());
                sheet.shapes.push(shp);
            }
            _ => {}
        }
    }
    Ok(())
}

/// A shape's rectangle in pixels: its anchor, or its place in its group.
fn rect(
    sheet: &Sheet,
    grid: &Grid,
    shapes: &[EShape],
    i: usize,
    depth: u32,
) -> Option<(f64, f64, f64, f64)> {
    let s = shapes.get(i)?;
    if let Some(a) = s.anchor {
        let a = biff_anchor(a);
        return Some((
            grid.x(a.from.0, a.from.2),
            grid.y(sheet, a.from.1, a.from.3),
            grid.x(a.to.0, a.to.2),
            grid.y(sheet, a.to.1, a.to.3),
        ));
    }
    if depth > 32 {
        return None;
    }
    let p = s.parent?;
    let (gx0, gy0, gx1, gy1) = rect(sheet, grid, shapes, p, depth + 1)?;
    let g = shapes[p].group_rect?;
    let c = s.child?;
    let (w, h) = (
        f64::from(g[2]) - f64::from(g[0]),
        f64::from(g[3]) - f64::from(g[1]),
    );
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    let fx = |v: i32| gx0 + (f64::from(v) - f64::from(g[0])) / w * (gx1 - gx0);
    let fy = |v: i32| gy0 + (f64::from(v) - f64::from(g[1])) / h * (gy1 - gy0);
    Some((fx(c[0]), fy(c[1]), fx(c[2]), fy(c[3])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ver: u16, inst: u16, typ: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ((inst << 4) | ver).to_le_bytes().to_vec();
        v.extend_from_slice(&typ.to_le_bytes());
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn grouped_shapes_have_parents_and_child_anchors() {
        let mut grp = rec(
            1,
            0,
            0xF009,
            &[0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 100, 0, 0, 0],
        );
        grp.extend(rec(2, 0, 0xF00A, &[1, 4, 0, 0, 1, 0, 0, 0]));
        grp.extend(rec(0, 0, 0xF010, &[0; 18]));
        grp.extend(rec(0, 0, 0xF011, &[]));
        let mut child = rec(2, 3, 0xF00A, &[2, 4, 0, 0, 2, 0, 0, 0]);
        child.extend(rec(
            0,
            0,
            0xF00F,
            &[10, 0, 0, 0, 10, 0, 0, 0, 50, 0, 0, 0, 50, 0, 0, 0],
        ));
        child.extend(rec(0, 0, 0xF011, &[]));
        let mut group = rec(15, 0, 0xF004, &grp);
        group.extend(rec(15, 0, 0xF004, &child));
        let d = rec(15, 0, 0xF003, &group);
        let s = shapes(&d);
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].parent, Some(0));
        assert_eq!(s[1].spt, 3);
        assert_eq!(s[1].child, Some([10, 10, 50, 50]));
        assert!(s[0].group_rect.is_some() && s[0].client && s[1].client);
        assert_eq!(s[0].anchor, Some([0; 8]));
    }

    /// The three kinds of shape a drawing starts with: a drawing container
    /// holding groups, a group alone, a shape alone.
    #[test]
    fn a_drawing_may_start_at_any_level() {
        let sp = rec(15, 0, 0xF004, &rec(2, 1, 0xF00A, &[0; 8]));
        let group = rec(15, 0, 0xF003, &sp);
        let drawing = rec(15, 0, 0xF002, &group);
        for d in [drawing, group.clone(), sp] {
            assert_eq!(shapes(&d).len(), 1);
        }
        assert_eq!(shapes(&[group.clone(), group].concat()).len(), 2);
    }

    #[test]
    fn hostile_drawings_do_not_panic() {
        let mut d = rec(15, 0, 0xF003, &[]);
        d.extend_from_slice(&[0xFF; 40]);
        let _ = shapes(&d);
        let _ = blips(&[0x0F, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF, 0xFF], 1 << 20);
    }
}
