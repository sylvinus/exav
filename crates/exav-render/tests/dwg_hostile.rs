//! DWG files of release 2000 made here, small ones whose objects overlap,
//! name one object many times or write lists in a few bits: what is read of
//! them is held to the limits, and the drawing says that a part was left out.

#![cfg(feature = "dwg")]

use exav_render::cad::{Drawing, Limits, read_dwg_with};

/// The bit codes of ODA spec chapter 2 that the objects here need.
#[derive(Clone, Default)]
struct Bits(Vec<bool>);

impl Bits {
    fn bits(mut self, s: &str) -> Self {
        self.0.extend(s.bytes().map(|c| c == b'1'));
        self
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        for b in bytes {
            self.0.extend((0..8).rev().map(|i| b >> i & 1 == 1));
        }
        self
    }

    fn bs(self, v: u16) -> Self {
        self.bits("00").raw(&v.to_le_bytes())
    }

    fn bl(self, v: u32) -> Self {
        self.bits("00").raw(&v.to_le_bytes())
    }

    fn h(self, code: u8, v: u32) -> Self {
        self.raw(&[code << 4 | 4]).raw(&v.to_be_bytes())
    }

    fn tv(self, s: &[u8]) -> Self {
        self.bs(s.len() as u16).raw(s)
    }

    fn bytes(&self) -> Vec<u8> {
        self.0
            .chunks(8)
            .map(|c| (0..8).fold(0, |b, i| b << 1 | u8::from(c.get(i) == Some(&true))))
            .collect()
    }
}

/// An object of `size` bytes, as MS writes it in two modules.
fn sized(size: usize) -> [u8; 4] {
    let (low, high) = ((size & 0x7FFF) as u16 | 0x8000, (size >> 15) as u16);
    let (low, high) = (low.to_le_bytes(), high.to_le_bytes());
    [low[0], low[1], high[0], high[1]]
}

/// What an object starts with, up to its type's own data, when its handles
/// are `bits` bits in: an entity of model space whose next is the handle after
/// its own, or another object.
fn head(kind: u16, handle: u32, entity: bool, bits: usize) -> Bits {
    let b = Bits::default().bs(kind).raw(&(bits as u32).to_le_bytes());
    let b = b.h(0, handle).bs(0);
    if entity {
        b.bits("010")
            .bl(0)
            .bits("1")
            .bs(0)
            .bits("010000")
            .bs(0)
            .raw(&[0])
    } else {
        b.bl(0)
    }
}

fn object(kind: u16, handle: u32, entity: bool, data: &Bits, handles: Bits) -> Vec<u8> {
    let whole = |bits| {
        let mut b = head(kind, handle, entity, bits);
        b.0.extend(&data.0);
        b
    };
    let mut b = whole(whole(0).0.len());
    b.0.extend(&handles.0);
    let body = b.bytes();
    [&sized(body.len())[..], &body, &[0, 0]].concat()
}

const MODEL_SPACE: u32 = 0x10;
const SHARED: u32 = 0x20;
const FIRST: u32 = 0x1000;

/// The record of a model space with `n` entities from [`FIRST`] on.
fn model_space(n: u32) -> Vec<u8> {
    let data = Bits::default()
        .tv(b"*Model_Space")
        .bits("0")
        .bs(0)
        .bits("0")
        .bits("00000")
        .bits("101010")
        .tv(b"")
        .raw(&[0])
        .tv(b"")
        .bl(0);
    let handles = Bits::default()
        .h(4, 0)
        .h(3, 0)
        .h(5, 0)
        .h(5, 0)
        .h(4, FIRST)
        .h(4, FIRST + n - 1)
        .h(3, 0)
        .h(5, 0);
    object(0x31, MODEL_SPACE, false, &data, handles)
}

/// A file of `objects`, each a handle and where it is in `body`.
fn file(body: &[u8], objects: &[(u32, usize)]) -> Vec<u8> {
    const LOCATORS_END: [u8; 16] = [
        0x95, 0xA0, 0x4E, 0x28, 0x99, 0x82, 0x1A, 0xE5, 0x5E, 0x41, 0xE0, 0x5F, 0x9D, 0x3A, 0x4D,
        0x00,
    ];
    const HEADER: [u8; 16] = [
        0xCF, 0x7B, 0x1F, 0x23, 0xFD, 0xDE, 0x38, 0xA9, 0x5F, 0x7C, 0x68, 0xB8, 0x4E, 0x6D, 0x33,
        0x5F,
    ];
    const CLASSES: [u8; 16] = [
        0x8D, 0xA1, 0xC4, 0xB8, 0xC4, 0xA9, 0xF8, 0xC5, 0xC0, 0xDC, 0xF4, 0x5F, 0xE7, 0xCF, 0xB6,
        0x8A,
    ];
    let modular = |mut v: usize, last: usize| {
        let mut out = Vec::new();
        while v >= last {
            out.push(v as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    };
    let (header, classes, start) = (0x80, 0xA8, 0xD0);
    let mut out = b"AC1015".to_vec();
    out.resize(0x13, 0);
    out.extend(30u16.to_le_bytes());
    out.extend(3u32.to_le_bytes());
    let map = start + body.len();
    for (number, at, size) in [(0u8, header, 20), (1, classes, 20), (2, map, 1 << 30)] {
        out.push(number);
        out.extend((at as u32).to_le_bytes());
        out.extend((size as u32).to_le_bytes());
    }
    out.extend([0, 0]);
    out.extend(LOCATORS_END);
    out.resize(header, 0);
    out.extend(HEADER);
    out.resize(classes, 0);
    out.extend(CLASSES);
    out.resize(start, 0);
    out.extend(body);
    // A section an object: each starts counting from 0.
    for &(handle, at) in objects {
        let entry = [modular(handle as usize, 0x80), modular(start + at, 0x40)].concat();
        out.extend((entry.len() as u16 + 2).to_be_bytes());
        out.extend(entry);
        out.extend([0, 0]);
    }
    out.extend([0, 2, 0, 0]);
    out
}

/// A model space of the entities `make` gives, after the object `shared`.
fn drawing(shared: Vec<u8>, n: u32, make: impl Fn(u32) -> Vec<u8>) -> Vec<u8> {
    let mut body = model_space(n);
    let mut objects = vec![(MODEL_SPACE, 0), (SHARED, body.len())];
    body.extend(shared);
    for i in 0..n {
        objects.push((FIRST + i, body.len()));
        body.extend(make(FIRST + i));
    }
    file(&body, &objects)
}

fn read(bytes: &[u8]) -> Drawing {
    let limits = Limits {
        max_decompressed_bytes: 4 << 20,
        ..Limits::default()
    };
    let d = read_dwg_with(bytes, &limits).unwrap();
    assert!(!d.blocks[0].entities.is_empty());
    d
}

#[test]
fn polylines_that_share_their_vertices_are_held_to_the_limit() {
    const ZEROS: usize = 20_000;
    let polylines = |n: u32| {
        let mut body = model_space(n);
        let mut objects = vec![(MODEL_SPACE, 0)];
        // Each one runs to the end of the zeros after the last: two bits a
        // coordinate, the same as the one before.
        let one = |i: u32, end: usize, at: usize| {
            let size = (end - at).saturating_sub(4);
            let b = head(77, FIRST + i, true, size.saturating_sub(16) * 8);
            let b = b.bs(0).bl(2 * (ZEROS as u32 - 100)).raw(&[0; 16]);
            [&sized(size)[..], &b.bytes()].concat()
        };
        let each = one(0, 0, 0).len();
        let end = body.len() + each * n as usize + ZEROS;
        for i in 0..n {
            objects.push((FIRST + i, body.len()));
            let b = one(i, end, body.len());
            body.extend(b);
        }
        body.resize(end + 8, 0);
        file(&body, &objects)
    };
    let vertices = |d: &Drawing| -> usize {
        d.blocks[0]
            .entities
            .iter()
            .filter_map(|e| match &e.kind {
                exav_render::cad::EntityKind::LwPolyline(p) => Some(p.vertices.len()),
                _ => None,
            })
            .sum()
    };
    let one = read(&polylines(1));
    assert_eq!((vertices(&one), one.limit_reached), (39_800, None));
    let many = read(&polylines(50));
    assert!(vertices(&many) < 4 << 20 >> 5, "{}", vertices(&many));
    assert!(many.limit_reached.is_some());
}

#[test]
fn an_object_that_many_entities_name_is_not_read_for_each() {
    let entries = 10_000;
    let mut names = Bits::default().bl(entries).bs(0).raw(&[0]);
    let mut handles = Bits::default().h(4, 0).h(3, 0);
    for _ in 0..entries {
        names = names.bits("10");
        handles = handles.raw(&[0]);
    }
    let dictionary = object(0x2A, SHARED, false, &names, handles);
    let texts = |n| {
        drawing(dictionary.clone(), n, |handle| {
            let data = Bits::default()
                .bits("101010101010101010")
                .bits("0101")
                .bs(1)
                .bs(1)
                .bits("0101")
                .tv(b"x")
                .bs(1)
                .bits("010");
            let handles = Bits::default().h(3, SHARED).h(5, 0).h(5, 0);
            object(44, handle, true, &data, handles)
        })
    };
    assert_eq!(read(&texts(20)).limit_reached, None);
    let many = read(&texts(2000)).limit_reached;
    assert!(many.unwrap().contains("the rest was not read"));
}

#[test]
fn a_long_name_that_many_entities_have_is_held_to_the_limit() {
    let layer = object(
        0x33,
        SHARED,
        false,
        &Bits::default().tv(&[b'n'; 30_000]),
        Bits::default().h(4, 0).h(3, 0),
    );
    let lines = |n| {
        drawing(layer.clone(), n, |handle| {
            let handles = Bits::default().h(3, 0).h(5, SHARED);
            object(19, handle, true, &Bits::default(), handles)
        })
    };
    let few = read(&lines(20));
    assert_eq!(few.blocks[0].entities[19].layer.len(), 30_000);
    assert_eq!(few.limit_reached, None);
    let many = read(&lines(1000));
    let held: usize = many.blocks[0].entities.iter().map(|e| e.layer.len()).sum();
    // The first is the one read from the layer itself.
    assert!(held <= (4 << 20) + 30_000, "{held}");
    assert!(many.limit_reached.is_some());
}
