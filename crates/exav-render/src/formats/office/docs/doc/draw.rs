//! Pictures and shapes: inline pictures in the data stream and floating
//! shapes in the drawing layer ([MS-DOC] 2.9.190, 2.9.253, [MS-ODRAW]).

use super::fib::{Fib, idx};
use super::story::Story;
use super::{Plc, Reader, Spa};
use crate::formats::office::common::bytes::{u16_at, u32_at};
use crate::formats::office::common::image;
use crate::formats::office::common::key::Key;
use crate::formats::office::docs::error::Result;
use crate::formats::office::docs::model::*;
use exav_unpack::officeart::{self as escher, Rec, read_at};
use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

const TWIP_EMU: i64 = 635;

#[cfg(test)]
thread_local! {
    /// The times the drawing layer was read on this thread, for the tests that
    /// count them.
    static LAYER_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// What the anchors of floating shapes look up, made once for the document: an
/// anchor is a lookup, not a scan of the anchors, of the text boxes or of the
/// drawing layer.
#[derive(Default)]
pub(crate) struct Floats {
    /// The index in `spa_main` and `spa_hdr` of the first anchor at each
    /// character position (a header's counted from the start of the headers).
    spa_main: HashMap<Key<u32>, usize>,
    spa_hdr: HashMap<Key<u32>, usize>,
    /// The index in `txbx_main` and `txbx_hdr` of the first entry with 0 at
    /// byte 8, by the shape id at byte 14.
    txbx_main: HashMap<Key<u32>, usize>,
    txbx_hdr: HashMap<Key<u32>, usize>,
    /// The drawing layer, read when the first anchor needs it: `None` when
    /// there is none to read.
    layer: OnceCell<Option<Rc<Layer>>>,
}

impl Floats {
    /// The indexes of the anchors and text boxes read. `base` is where the
    /// headers start in character positions.
    pub(crate) fn new(
        spa_main: &[Spa],
        spa_hdr: &[Spa],
        base: u32,
        txbx_main: &Plc,
        txbx_hdr: &Plc,
    ) -> Floats {
        fn anchors(list: &[Spa], base: u32) -> HashMap<Key<u32>, usize> {
            let mut at = HashMap::new();
            for (i, s) in list.iter().enumerate() {
                if let Some(cp) = s.cp.checked_add(base) {
                    at.entry(Key::new(cp)).or_insert(i);
                }
            }
            at
        }
        fn boxes(plc: &Plc) -> HashMap<Key<u32>, usize> {
            let mut at = HashMap::new();
            for (k, d) in plc.data.iter().enumerate() {
                if u16_at(d, 8) == 0 {
                    at.entry(Key::new(u32_at(d, 14))).or_insert(k);
                }
            }
            at
        }
        Floats {
            spa_main: anchors(spa_main, 0),
            spa_hdr: anchors(spa_hdr, base),
            txbx_main: boxes(txbx_main),
            txbx_hdr: boxes(txbx_hdr),
            layer: OnceCell::new(),
        }
    }
}

/// The drawing layer of the table stream ([MS-ODRAW]), read once: the shapes
/// of the main text's drawing and of the headers' by shape id, and the
/// pictures of the store. It borrows nothing from the streams: the text of a
/// text box is read with the reader, which a borrow of them would block.
struct Layer {
    /// The first shape of each id, in the order of the drawing, groups before
    /// their members. A shape holds no members here.
    main: HashMap<Key<u32>, escher::OShape<'static>>,
    hdr: HashMap<Key<u32>, escher::OShape<'static>>,
    /// The store's pictures in order.
    blips: Vec<Option<BlipAt>>,
}

/// A picture record: its header, and where its body lies in the table stream
/// or in the WordDocument stream.
struct BlipAt {
    ver: u8,
    inst: u16,
    typ: u16,
    len: u32,
    in_delay: bool,
    body: Range<usize>,
}

impl BlipAt {
    /// The record `r`, read from `tbl` or from `wd`.
    fn of(r: &Rec, tbl: &[u8], wd: &[u8]) -> Option<BlipAt> {
        let (in_delay, body) = match (range_in(tbl, r.data), range_in(wd, r.data)) {
            (Some(b), _) => (false, b),
            (None, Some(b)) => (true, b),
            (None, None) => return None,
        };
        Some(BlipAt {
            ver: r.ver,
            inst: r.inst,
            typ: r.typ,
            len: r.len,
            in_delay,
            body,
        })
    }

    fn rec<'a>(&self, tbl: &'a [u8], wd: &'a [u8]) -> Rec<'a> {
        let stream = if self.in_delay { wd } else { tbl };
        Rec {
            ver: self.ver,
            inst: self.inst,
            typ: self.typ,
            len: self.len,
            data: stream.get(self.body.clone()).unwrap_or_default(),
            at: 0,
        }
    }
}

/// Where `part`, a slice of `whole`, lies in it.
fn range_in(whole: &[u8], part: &[u8]) -> Option<Range<usize>> {
    let start = (part.as_ptr() as usize).checked_sub(whole.as_ptr() as usize)?;
    let end = start.checked_add(part.len())?;
    (end <= whole.len()).then_some(start..end)
}

impl Layer {
    fn read(fib: &Fib, tbl: &[u8], wd: &[u8]) -> Option<Layer> {
        #[cfg(test)]
        LAYER_READS.with(|c| c.set(c.get() + 1));
        let (off, len) = fib.at(idx::DGG_INFO);
        let area = tbl.get(off..off.saturating_add(len).min(tbl.len()))?;
        let dgg = read_at(area, 0)?;
        // The drawings follow the group record, each a byte (1 for the
        // headers') and a container: the first two are looked at, and the first
        // of each kind is the one read.
        let mut pos = 8 + dgg.data.len();
        let (mut main, mut hdr) = (None, None);
        for _ in 0..2 {
            let Some(label) = area.get(pos).copied() else {
                break;
            };
            let Some(dg) = read_at(area, pos + 1) else {
                break;
            };
            pos += 1 + 8 + dg.data.len();
            let slot = if label == 1 { &mut hdr } else { &mut main };
            slot.get_or_insert_with(|| escher::drawing(&dg));
        }
        fn index(
            shapes: Vec<escher::OShape<'_>>,
            out: &mut HashMap<Key<u32>, escher::OShape<'static>>,
        ) {
            for mut s in shapes {
                let members = std::mem::take(&mut s.children);
                out.entry(Key::new(s.spid))
                    .or_insert_with(|| escher::OShape {
                        spt: s.spt,
                        spid: s.spid,
                        flags: s.flags,
                        props: escher::Props(
                            s.props
                                .0
                                .iter()
                                .map(|p| escher::Prop {
                                    id: p.id,
                                    value: p.value,
                                    complex: None,
                                })
                                .collect(),
                        ),
                        ..escher::OShape::default()
                    });
                index(members, out);
            }
        }
        let by_id = |d: Option<escher::Drawing<'_>>| {
            let mut m = HashMap::new();
            if let Some(d) = d {
                index(d.shapes, &mut m);
            }
            m
        };
        let blips = escher::blip_records(&dgg, wd)
            .iter()
            .map(|r| r.as_ref().and_then(|r| BlipAt::of(r, tbl, wd)))
            .collect();
        Some(Layer {
            main: by_id(main),
            hdr: by_id(hdr),
            blips,
        })
    }

    fn shape(&self, hdr: bool, id: u32) -> Option<&escher::OShape<'static>> {
        let shapes = if hdr { &self.hdr } else { &self.main };
        shapes.get(&Key::new(id))
    }
}

fn color_of(v: u32) -> Option<u32> {
    // A direct RGB value has no flags in the top byte.
    (v >> 24 == 0).then_some((v & 0xFF) << 16 | (v & 0xFF00) | (v >> 16) & 0xFF)
}

fn fixed(v: u32) -> i32 {
    // 16.16 fixed point to thousandths of a percent of the picture.
    ((i64::from(v as i32) * 100_000) >> 16) as i32
}

/// The picture record inside a BSE, or a bare picture record.
fn blip_of<'a>(r: &Rec<'a>) -> Option<Rec<'a>> {
    if r.typ == escher::BSE {
        return escher::bse_picture(r);
    }
    matches!(r.typ, 0xF01A..=0xF02A).then_some(*r)
}

impl Reader<'_> {
    fn add_blip(&mut self, b: escher::Blip) -> Result<Option<usize>> {
        let ext = match b.ext {
            "png" | "jpeg" | "gif" | "bmp" | "tiff" | "emf" | "wmf" => b.ext,
            _ => match image::ext(&b.data) {
                Some(e) => e,
                None => return Ok(None),
            },
        };
        self.b.alloc(b.data.len() as u64)?;
        Ok(Some(self.doc.add_media(ext, b.data)))
    }

    /// A picture character's picture, from the data stream.
    pub(crate) fn inline_picture(&mut self, loc: i32) -> Result<Option<Drawing>> {
        if self.word6 {
            return self.word6_picture(loc);
        }
        let at = loc as usize;
        if loc < 0 || at + 68 > self.data.len() {
            return Ok(None);
        }
        let lcb = u32_at(&self.data, at) as usize;
        let cb_header = usize::from(u16_at(&self.data, at + 4));
        let mm = u16_at(&self.data, at + 6);
        let (goal_x, goal_y) = (
            i64::from(u16_at(&self.data, at + 28)),
            i64::from(u16_at(&self.data, at + 30)),
        );
        let (mx, my) = (
            i64::from(u16_at(&self.data, at + 32)),
            i64::from(u16_at(&self.data, at + 34)),
        );
        if cb_header < 68 || lcb < cb_header {
            return Ok(None);
        }
        let end = at.saturating_add(lcb).min(self.data.len());
        let mut start = at + cb_header;
        if mm == 0x66 {
            start += 1 + usize::from(self.data.get(start).copied().unwrap_or(0));
        }
        let Some(body) = self.data.get(start..end) else {
            return Ok(None);
        };
        // The shape container, then the pictures it uses.
        let body = body.to_vec();
        let mut shape: Option<Vec<(u16, u32)>> = None;
        let mut blips = vec![];
        let mut pos = 0usize;
        while let Some(r) = read_at(&body, pos) {
            pos = pos + 8 + r.data.len();
            if r.typ == escher::SP_CONTAINER {
                let s = escher::sp_container(&r);
                shape = Some(s.props.0.iter().map(|p| (p.id, p.value)).collect());
            } else if let Some(bl) = blip_of(&r) {
                blips.push(bl);
            }
            if blips.len() > 4 {
                break;
            }
        }
        let props = shape.unwrap_or_default();
        let get = |id: u16| props.iter().rev().find(|p| p.0 == id).map(|p| p.1);
        let pib = get(0x0104).unwrap_or(1) as usize;
        let rec = blips.get(pib.saturating_sub(1)).or(blips.first()).copied();
        let Some(rec) = rec else { return Ok(None) };
        let Some(blip) = escher::blip(&rec, self.b.limits.max_part) else {
            return Ok(None);
        };
        let Some(media) = self.add_blip(blip)? else {
            return Ok(None);
        };
        let crop = Crop {
            t: get(0x0100).map(fixed).unwrap_or(0),
            b: get(0x0101).map(fixed).unwrap_or(0),
            l: get(0x0102).map(fixed).unwrap_or(0),
            r: get(0x0103).map(fixed).unwrap_or(0),
        };
        let m = &self.doc.media[media];
        let natural = image::natural_emu(&m.data);
        let (mut cx, mut cy) = (goal_x * mx / 1000 * TWIP_EMU, goal_y * my / 1000 * TWIP_EMU);
        if cx <= 0 || cy <= 0 {
            let (nx, ny) = natural.unwrap_or((914_400, 914_400));
            cx = nx;
            cy = ny;
        }
        Ok(Some(Drawing {
            anchor: None,
            cx,
            cy,
            name: "Picture".into(),
            descr: None,
            kind: DrawingKind::Picture { media, crop },
        }))
    }

    /// The picture a floating shape shows, and its text, by shape id.
    pub(crate) fn floating_shape(&mut self, cp: u32, story: Story) -> Result<Option<Drawing>> {
        let hdr = story == Story::Header;
        let (at, list) = if hdr {
            (&self.floats.spa_hdr, &self.spa_hdr)
        } else {
            (&self.floats.spa_main, &self.spa_main)
        };
        let Some(spa) = at.get(&Key::new(cp)).and_then(|&i| list.get(i)).cloned() else {
            return Ok(None);
        };
        let layer = self
            .floats
            .layer
            .get_or_init(|| Layer::read(&self.fib, &self.tbl, &self.wd).map(Rc::new))
            .clone();
        let Some(layer) = layer else { return Ok(None) };
        self.floating_inner(&layer, &spa, hdr)
    }

    fn floating_inner(&mut self, layer: &Layer, spa: &Spa, hdr: bool) -> Result<Option<Drawing>> {
        let Some(shape) = layer.shape(hdr, spa.lid) else {
            return Ok(None);
        };
        if shape.is_group() {
            return Ok(None);
        }
        let p = &shape.props;
        // Placement.
        let flags = spa.flags;
        let bx = (flags >> 1) & 3;
        let by = (flags >> 3) & 3;
        let wr = (flags >> 5) & 0xF;
        let below = flags & 0x4000 != 0;
        let width = i64::from(spa.rect[2]) - i64::from(spa.rect[0]);
        let height = i64::from(spa.rect[3]) - i64::from(spa.rect[1]);
        let anchor = Anchor {
            h_rel: match bx {
                0 => "margin",
                1 => "page",
                _ => "column",
            },
            v_rel: match by {
                0 => "margin",
                1 => "page",
                _ => "paragraph",
            },
            h_off: i64::from(spa.rect[0]) * TWIP_EMU,
            v_off: i64::from(spa.rect[1]) * TWIP_EMU,
            wrap: match wr {
                1 => Wrap::TopBottom,
                3 => Wrap::None,
                4 => Wrap::Tight,
                5 => Wrap::Through,
                _ => Wrap::Square,
            },
            behind: below,
            z: spa.cp % 1_000_000,
            dist: [
                p.get(0x0385).map(i64::from).unwrap_or(0),
                p.get(0x0387).map(i64::from).unwrap_or(0),
                p.get(0x0384).map(i64::from).unwrap_or(114_300),
                p.get(0x0386).map(i64::from).unwrap_or(114_300),
            ],
            ..Anchor::default()
        };
        let (cx, cy) = (width.max(0) * TWIP_EMU, height.max(0) * TWIP_EMU);
        // A picture shape; its bitmap may be in the delay stream (the
        // WordDocument stream).
        if let Some(pib) = p.get(0x0104).filter(|v| *v > 0) {
            let blip = layer
                .blips
                .get(pib as usize - 1)
                .and_then(Option::as_ref)
                .and_then(|r| escher::blip(&r.rec(&self.tbl, &self.wd), self.b.limits.max_part));
            if let Some(blip) = blip
                && let Some(media) = self.add_blip(blip)?
            {
                let crop = Crop {
                    t: p.get(0x0100).map(fixed).unwrap_or(0),
                    b: p.get(0x0101).map(fixed).unwrap_or(0),
                    l: p.get(0x0102).map(fixed).unwrap_or(0),
                    r: p.get(0x0103).map(fixed).unwrap_or(0),
                };
                return Ok(Some(Drawing {
                    anchor: Some(anchor),
                    cx,
                    cy,
                    name: "Picture".into(),
                    descr: None,
                    kind: DrawingKind::Picture { media, crop },
                }));
            }
        }
        // A text box or an autoshape.
        let (plc, boxes) = if hdr {
            (&self.txbx_hdr, &self.floats.txbx_hdr)
        } else {
            (&self.txbx_main, &self.floats.txbx_main)
        };
        let base_tx = if hdr {
            self.base_hdr_txbx()
        } else {
            self.base_txbx()
        };
        let text_range = boxes.get(&Key::new(spa.lid)).and_then(|&k| {
            Some((
                base_tx.checked_add(*plc.cps.get(k)?)?,
                base_tx.checked_add(*plc.cps.get(k + 1)?)?,
            ))
        });
        let preset = match shape.spt {
            2 => "roundRect",
            3 => "ellipse",
            4 => "diamond",
            5 => "triangle",
            6 => "rtTriangle",
            7 => "parallelogram",
            8 => "trapezoid",
            9 => "hexagon",
            10 => "octagon",
            11 => "plus",
            12 => "star5",
            13 => "rightArrow",
            20 | 32 => "line",
            _ => "rect",
        };
        let mut sh = Shape {
            preset,
            ..Shape::default()
        };
        let filled = p.flag(0x01BF, 4) != Some(false);
        if filled {
            let c = p.get(0x0181).and_then(color_of).unwrap_or(0xFFFFFF);
            sh.fill = Fill::Solid(c);
        }
        if p.flag(0x01FF, 3) != Some(false) && (p.get(0x01C0).is_some() || shape.spt == 20) {
            let c = p.get(0x01C0).and_then(color_of).unwrap_or(0);
            sh.line = Some(Line {
                color: Color::Rgb(c),
                width: p.get(0x01CB).map(i64::from).unwrap_or(9525),
                dash: "solid",
            });
        }
        sh.insets = [
            p.get(0x0081).map(i64::from).unwrap_or(91_440),
            p.get(0x0082).map(i64::from).unwrap_or(45_720),
            p.get(0x0083).map(i64::from).unwrap_or(91_440),
            p.get(0x0084).map(i64::from).unwrap_or(45_720),
        ];
        sh.v_anchor = match p.get(0x0087).unwrap_or(0) {
            1 | 4 | 5 | 8 | 9 => "ctr",
            2 | 3 | 6 | 7 => "b",
            _ => "t",
        };
        sh.flip_h = shape.flags & escher::F_FLIP_H != 0;
        sh.flip_v = shape.flags & escher::F_FLIP_V != 0;
        sh.rot = ((p.get(0x0004).unwrap_or(0) as i32 as i64 * 60_000) >> 16) as i32;
        if let Some((a, b)) = text_range {
            let b = b.min(self.text.len() as u32);
            if b > a + 1 {
                let mut blocks = self.story_blocks(a, b, Story::Textbox)?;
                // The mark that ends the text box is not a paragraph of it.
                if blocks.len() > 1
                    && let Some(Block::Para(last)) = blocks.last()
                    && last.content.is_empty()
                {
                    blocks.pop();
                }
                sh.text = blocks;
            }
        }
        Ok(Some(Drawing {
            anchor: Some(anchor),
            cx,
            cy,
            name: "Shape".into(),
            descr: None,
            kind: DrawingKind::Shape(sh),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours_and_fixed_point() {
        assert_eq!(color_of(0x0000_00FF), Some(0xFF0000));
        assert_eq!(color_of(0x0100_0000), None);
        assert_eq!(color_of(0x00FF_8000), Some(0x0080FF));
        // 0.25 of the picture.
        assert_eq!(fixed(0x4000), 25_000);
    }

    /// An OfficeArt record: version, instance, type and body.
    fn rec(ver: u8, inst: u16, typ: u16, body: &[u8]) -> Vec<u8> {
        let mut v = (u16::from(ver) | inst << 4).to_le_bytes().to_vec();
        v.extend_from_slice(&typ.to_le_bytes());
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    /// A shape record: its type, id, flags and picture (0 for none).
    fn shape(spt: u16, spid: u32, flags: u32, pib: u32) -> Vec<u8> {
        let mut fsp = spid.to_le_bytes().to_vec();
        fsp.extend_from_slice(&flags.to_le_bytes());
        let mut kids = rec(2, spt, escher::FSP, &fsp);
        if pib > 0 {
            let mut prop = 0x4104u16.to_le_bytes().to_vec();
            prop.extend_from_slice(&pib.to_le_bytes());
            kids.extend(rec(3, 1, escher::FOPT, &prop));
        }
        rec(0xF, 0, escher::SP_CONTAINER, &kids)
    }

    /// A PNG picture record of the store: `payload` after its 17 bytes of
    /// header. Kept in the record itself, or in the WordDocument stream (at
    /// 16) when `delayed`.
    fn blip_entry(payload: &[u8], delayed: bool) -> (Vec<u8>, Vec<u8>) {
        let mut body = vec![0u8; 17];
        body.extend_from_slice(payload);
        let blip = rec(0, 0x6E0, 0xF01E, &body);
        let mut bse = vec![0u8; 36];
        bse[20..24].copy_from_slice(&(blip.len() as u32).to_le_bytes());
        if delayed {
            bse[28..32].copy_from_slice(&16u32.to_le_bytes());
            (rec(2, 6, escher::BSE, &bse), blip)
        } else {
            bse.extend(blip);
            (rec(2, 6, escher::BSE, &bse), vec![])
        }
    }

    /// A positions list: the positions, then the entries.
    fn plc(cps: &[u32], entries: &[Vec<u8>]) -> Vec<u8> {
        let mut v: Vec<u8> = cps.iter().flat_map(|c| c.to_le_bytes()).collect();
        v.extend(entries.concat());
        v
    }

    /// `SHAPES` anchors of floating shapes: the drawing layer is read once,
    /// and each anchor finds its place in the list of anchors, its shape and
    /// its text box by a lookup of a key. A read of the layer for each anchor
    /// shows in the count of reads, and a scan of the anchors, the shapes or
    /// the text boxes shows in the count of comparisons of keys.
    #[test]
    fn many_floating_shapes_read_the_drawing_layer_once() {
        use crate::formats::office::common::key::COMPARED;
        use crate::formats::office::docs::limits::{Budget, Limits};
        const SHAPES: u32 = 2_000;
        // Even shapes show picture 1 to 4 of the store, odd ones are
        // rectangles. The id of shape `i` is 1000 + i.
        let payloads = [b"png0", b"png1", b"png2", b"png3"];
        let entries: Vec<(Vec<u8>, Vec<u8>)> = payloads
            .iter()
            .enumerate()
            .map(|(k, p)| blip_entry(*p, k == 2))
            .collect();
        let bstore = rec(
            0xF,
            4,
            escher::BSTORE_CONTAINER,
            &entries
                .iter()
                .flat_map(|e| e.0.clone())
                .collect::<Vec<u8>>(),
        );
        let mut wd = vec![0u8; 16];
        wd.extend(&entries[2].1);
        // A group of one rectangle, first of the drawing, with the id of the
        // third shape: the first shape of an id, in the order of the layer,
        // is the one an anchor finds.
        let nested = rec(
            0xF,
            0,
            escher::SPGR_CONTAINER,
            &[shape(0, 5000, 5, 0), shape(1, 1002, 0, 0)].concat(),
        );
        let mut members = nested;
        for i in 0..SHAPES {
            let pib = if i % 2 == 0 { i / 2 % 4 + 1 } else { 0 };
            members.extend(shape(if pib > 0 { 75 } else { 1 }, 1000 + i, 0, pib));
        }
        let group = rec(
            0xF,
            0,
            escher::SPGR_CONTAINER,
            &[shape(0, 1, 5, 0), members].concat(),
        );
        let mut layer = rec(0xF, 0, escher::DGG_CONTAINER, &bstore);
        layer.push(0);
        layer.extend(rec(0xF, 0, escher::DG_CONTAINER, &group));
        // The headers' drawing, after it, marked 1: a picture of the second
        // of the store.
        let header_group = rec(
            0xF,
            0,
            escher::SPGR_CONTAINER,
            &[shape(0, 2, 5, 0), shape(75, 9000, 0, 2)].concat(),
        );
        layer.push(1);
        layer.extend(rec(0xF, 0, escher::DG_CONTAINER, &header_group));
        // The anchors: each at its own position, the last on the group.
        let spa = |lid: u32, left: i32| {
            let mut d = lid.to_le_bytes().to_vec();
            for v in [left, 0, left + 100, 50] {
                d.extend_from_slice(&v.to_le_bytes());
            }
            d.resize(26, 0);
            d
        };
        let cps: Vec<u32> = (0..=SHAPES + 1).map(|i| 10 * (i + 1)).collect();
        let mut anchors: Vec<Vec<u8>> = (0..SHAPES).map(|i| spa(1000 + i, i as i32)).collect();
        anchors.push(spa(5000, 0));
        // Text boxes of some of the rectangles.
        let boxed: Vec<u32> = (0..SHAPES).filter(|i| i % 10 == 1).collect();
        let box_entries: Vec<Vec<u8>> = boxed
            .iter()
            .map(|i| {
                let mut d = vec![0u8; 22];
                d[14..18].copy_from_slice(&(1000 + i).to_le_bytes());
                d
            })
            .collect();
        let box_cps: Vec<u32> = (0..=boxed.len() as u32).map(|k| 5 * k).collect();
        let (spa_plc, box_plc) = (plc(&cps, &anchors), plc(&box_cps, &box_entries));
        // The headers' anchor, at 5 from where the headers start.
        let header_plc = plc(&[5, 6], &[spa(9000, 7)]);
        let mut tbl = spa_plc.clone();
        let header_at = tbl.len();
        tbl.extend(&header_plc);
        let box_at = tbl.len();
        tbl.extend(&box_plc);
        let layer_at = tbl.len();
        tbl.extend(&layer);
        let mut pairs = vec![(0u32, 0u32); 60];
        pairs[idx::PLC_SPA_MOM] = (0, spa_plc.len() as u32);
        pairs[idx::PLC_SPA_HDR] = (header_at as u32, header_plc.len() as u32);
        pairs[idx::PLCFTXBX_TXT] = (box_at as u32, box_plc.len() as u32);
        pairs[idx::DGG_INFO] = (layer_at as u32, layer.len() as u32);
        let fib = Fib {
            n_fib: 0xC1,
            which_table: true,
            encrypted: false,
            ccp_text: 1000,
            ccp_ftn: 0,
            ccp_hdd: 0,
            ccp_atn: 0,
            ccp_edn: 0,
            ccp_txbx: 0,
            ccp_hdr_txbx: 0,
            pairs,
        };
        let mut budget = Budget::new(Limits::default());
        let clx = super::super::fib::Clx {
            pieces: vec![],
            prcs: vec![],
        };
        let mut r = Reader::new(&mut budget, wd, tbl, vec![], fib, clx, vec![]);
        r.read_shapes_table();
        LAYER_READS.with(|c| c.set(0));
        COMPARED.with(|c| c.set(0));
        for i in 0..SHAPES {
            let d = r
                .floating_shape(10 * (i + 1), Story::Main)
                .unwrap()
                .unwrap_or_else(|| panic!("no shape for anchor {i}"));
            let at = d.anchor.as_ref().unwrap();
            assert_eq!(at.h_off, i64::from(i) * TWIP_EMU, "anchor {i}");
            assert_eq!(d.cx, 100 * TWIP_EMU);
            match d.kind {
                // The third shape is the nested rectangle of the same id.
                DrawingKind::Shape(s) => {
                    assert!(i % 2 == 1 || i == 2, "anchor {i}");
                    assert_eq!(s.preset, "rect");
                }
                DrawingKind::Picture { media, .. } => {
                    assert!(i % 2 == 0 && i != 2, "anchor {i}");
                    assert_eq!(r.doc.media[media].data, payloads[(i / 2 % 4) as usize]);
                }
            }
        }
        // A group is no drawing, and a position with no anchor has no shape.
        assert!(
            r.floating_shape(10 * (SHAPES + 1), Story::Main)
                .unwrap()
                .is_none()
        );
        assert!(r.floating_shape(7, Story::Main).unwrap().is_none());
        // A header's anchor is at its position from where the headers start,
        // 1,000, and finds its shape in the headers' drawing alone.
        let header = r.floating_shape(1005, Story::Header).unwrap().unwrap();
        match header.kind {
            DrawingKind::Picture { media, .. } => assert_eq!(r.doc.media[media].data, payloads[1]),
            DrawingKind::Shape(_) => panic!("a picture is expected"),
        }
        assert!(r.floating_shape(5, Story::Header).unwrap().is_none());
        assert!(r.floating_shape(1005, Story::Main).unwrap().is_none());
        assert_eq!(r.doc.media.len(), 4);
        let (reads, compared) = (LAYER_READS.with(|c| c.get()), COMPARED.with(|c| c.get()));
        assert_eq!(reads, 1, "the layer was read {reads} times");
        assert!(
            compared >= u64::from(SHAPES),
            "the count reaches the lookups: {compared}"
        );
        assert!(
            compared <= 4 * u64::from(SHAPES),
            "{compared} comparisons for {SHAPES} anchors"
        );
    }
}
