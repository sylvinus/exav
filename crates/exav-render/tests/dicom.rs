//! The DICOM reader on small files built here: the layouts, the mapping of
//! stored values to grey, the limits and what is named as not read.

use std::io::Write;

use exav_render::dicom::{Dicom, Frame, Limits, Why, detect};

const EXPLICIT: &str = "1.2.840.10008.1.2.1";
const IMPLICIT: &str = "1.2.840.10008.1.2";
const BIG: &str = "1.2.840.10008.1.2.2";
const DEFLATED: &str = "1.2.840.10008.1.2.1.99";
const RLE: &str = "1.2.840.10008.1.2.5";

/// A data element, in the encoding of `syntax`.
fn element(syntax: &str, group: u16, element: u16, vr: &str, value: &[u8]) -> Vec<u8> {
    let big = syntax == BIG;
    let u16b = |v: u16| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let u32b = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut value = value.to_vec();
    if value.len() % 2 == 1 {
        value.push(if vr == "UI" || vr == "OB" { 0 } else { b' ' });
    }
    let mut out = [u16b(group), u16b(element)].concat();
    if syntax == IMPLICIT {
        out.extend(u32b(value.len() as u32));
    } else if matches!(vr, "OB" | "OD" | "OF" | "OW" | "SQ" | "UN" | "UT") {
        out.extend(vr.as_bytes());
        out.extend([0, 0]);
        out.extend(u32b(value.len() as u32));
    } else {
        out.extend(vr.as_bytes());
        out.extend(u16b(value.len() as u16));
    }
    out.extend(value);
    out
}

/// The numbers of a picture.
struct Pic {
    syntax: &'static str,
    rows: u16,
    cols: u16,
    samples: u16,
    photometric: &'static str,
    allocated: u16,
    stored: u16,
    signed: u16,
    extra: Vec<Vec<u8>>,
}

impl Default for Pic {
    fn default() -> Self {
        Pic {
            syntax: EXPLICIT,
            rows: 2,
            cols: 2,
            samples: 1,
            photometric: "MONOCHROME2",
            allocated: 16,
            stored: 16,
            signed: 0,
            extra: Vec::new(),
        }
    }
}

impl Pic {
    fn num(&self, group: u16, el: u16, v: u16) -> Vec<u8> {
        let v = if self.syntax == BIG {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        element(self.syntax, group, el, "US", &v)
    }

    fn text(&self, group: u16, el: u16, vr: &str, v: &str) -> Vec<u8> {
        element(self.syntax, group, el, vr, v.as_bytes())
    }

    /// The data set with `pixels` as its pixel data element.
    fn set(&self, pixels: Vec<u8>) -> Vec<u8> {
        let mut parts = vec![
            self.text(0x0008, 0x0016, "UI", "1.2.840.10008.5.1.4.1.1.2"),
            self.text(0x0010, 0x0010, "PN", "Doe^Jane"),
            self.num(0x0028, 0x0002, self.samples),
            self.text(0x0028, 0x0004, "CS", self.photometric),
            self.num(0x0028, 0x0010, self.rows),
            self.num(0x0028, 0x0011, self.cols),
            self.num(0x0028, 0x0100, self.allocated),
            self.num(0x0028, 0x0101, self.stored),
            self.num(0x0028, 0x0102, self.stored - 1),
            self.num(0x0028, 0x0103, self.signed),
        ];
        parts.extend(self.extra.clone());
        parts.sort_by_key(|p| {
            let at = if self.syntax == BIG {
                [p[1], p[0], p[3], p[2]]
            } else {
                [p[0], p[1], p[2], p[3]]
            };
            (
                u16::from_le_bytes([at[0], at[1]]),
                u16::from_le_bytes([at[2], at[3]]),
            )
        });
        parts.push(pixels);
        parts.concat()
    }

    /// A whole file, the pixels native.
    fn file(&self, pixels: &[u8]) -> Vec<u8> {
        let vr = if self.allocated == 16 { "OW" } else { "OB" };
        self.wrap(&self.set(element(self.syntax, 0x7FE0, 0x0010, vr, pixels)))
    }

    /// A whole file, the pixels in fragments.
    fn encapsulated(&self, fragments: &[Vec<u8>]) -> Vec<u8> {
        let mut pixels = [
            &[0xE0, 0x7F, 0x10, 0x00][..],
            b"OB",
            &[0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
            // An empty offset table.
            &[0xFE, 0xFF, 0x00, 0xE0, 0, 0, 0, 0],
        ]
        .concat();
        for f in fragments {
            pixels.extend([0xFE, 0xFF, 0x00, 0xE0]);
            pixels.extend((f.len() as u32).to_le_bytes());
            pixels.extend(f);
        }
        pixels.extend([0xFE, 0xFF, 0xDD, 0xE0, 0, 0, 0, 0]);
        self.wrap(&self.set(pixels))
    }

    fn wrap(&self, set: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 128];
        out.extend(b"DICM");
        out.extend(element(EXPLICIT, 2, 0x10, "UI", self.syntax.as_bytes()));
        if self.syntax == DEFLATED {
            let mut z = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
            z.write_all(set).unwrap();
            out.extend(z.finish().unwrap());
        } else {
            out.extend(set);
        }
        out
    }
}

fn words(syntax: &str, v: &[u16]) -> Vec<u8> {
    v.iter()
        .flat_map(|&w| {
            if syntax == BIG {
                w.to_be_bytes()
            } else {
                w.to_le_bytes()
            }
        })
        .collect()
}

fn open(file: Vec<u8>) -> Dicom {
    Dicom::open(file, Limits::default()).unwrap()
}

fn gray(d: &Dicom, i: usize) -> Vec<i32> {
    match d.frame(i).unwrap() {
        Frame::Gray { values, .. } => values,
        _ => panic!("not whole numbers"),
    }
}

fn real(d: &Dicom, i: usize) -> Vec<f64> {
    match d.frame(i).unwrap() {
        Frame::Real { values, .. } => values,
        _ => panic!("not real numbers"),
    }
}

fn rgb(d: &Dicom) -> Vec<u8> {
    match d.frame(0).unwrap() {
        Frame::Color { rgb, .. } => rgb,
        _ => panic!("grey"),
    }
}

/// The grey bytes of frame 0, one a pixel.
fn shown(d: &Dicom, window: Option<(f64, f64)>) -> Vec<u8> {
    let f = d.frame(0).unwrap();
    d.render(&f, 0, window)
        .rgba
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| p[0])
        .collect()
}

#[test]
fn every_native_encoding_gives_the_stored_values() {
    for syntax in [EXPLICIT, IMPLICIT, BIG, DEFLATED] {
        let p = Pic {
            syntax,
            stored: 12,
            signed: 1,
            ..Pic::default()
        };
        // 0xFFF is -1 in 12 bits; the high bits are not part of the value.
        let file = p.file(&words(syntax, &[0x0001, 0x0FFF, 0x0800, 0xF7FF]));
        let d = open(file);
        assert_eq!(gray(&d, 0), [1, -1, -2048, 2047], "{syntax}");
    }
}

#[test]
fn a_bare_data_set_and_a_meta_group_alone_are_read() {
    let p = Pic::default();
    let pixels = words(EXPLICIT, &[1, 2, 3, 4]);
    let bare = p.set(element(EXPLICIT, 0x7FE0, 0x0010, "OW", &pixels));
    assert!(detect(&bare));
    assert_eq!(gray(&open(bare.clone()), 0), [1, 2, 3, 4]);
    let implicit = Pic {
        syntax: IMPLICIT,
        ..Pic::default()
    };
    let bare = implicit.set(element(IMPLICIT, 0x7FE0, 0x0010, "OW", &pixels));
    assert!(detect(&bare));
    assert_eq!(gray(&open(bare), 0), [1, 2, 3, 4]);
    // Without a DICOM SOP class UID a bare data set is not taken for DICOM.
    assert!(!detect(&element(EXPLICIT, 8, 0x0016, "UI", b"9.9.9")));
    assert!(!detect(&element(EXPLICIT, 8, 0x0060, "CS", b"CT")));
    assert!(!detect(b"just some text that is long enough to be read"));
}

#[test]
fn eight_bit_words_of_a_big_endian_file_are_swapped_back() {
    let p = Pic {
        syntax: BIG,
        allocated: 8,
        stored: 8,
        ..Pic::default()
    };
    // As `OW`: each word holds the second byte first.
    let file = p.wrap(&p.set(element(BIG, 0x7FE0, 0x0010, "OW", &[2, 1, 4, 3])));
    assert_eq!(gray(&open(file), 0), [1, 2, 3, 4]);
}

#[test]
fn the_window_follows_the_standard() {
    let mut p = Pic {
        rows: 1,
        cols: 4,
        signed: 1,
        ..Pic::default()
    };
    p.extra = vec![
        p.text(0x0028, 0x1050, "DS", "40"),
        p.text(0x0028, 0x1051, "DS", "400"),
        p.text(0x0028, 0x1052, "DS", "-1024"),
        p.text(0x0028, 0x1053, "DS", "1"),
    ];
    // In Hounsfield units: -1024, -160, 40 and 240.
    let file = p.file(&words(EXPLICIT, &[0, 864, 1064, 1264]));
    let d = open(file.clone());
    // PS3.3 C.11.2.1.2, centre 40, width 400.
    assert_eq!(shown(&d, None), [0, 0, 128, 255]);
    assert_eq!(shown(&d, Some((-160.0, 2.0))), [0, 255, 255, 255]);
    // MONOCHROME1 inverts.
    p.photometric = "MONOCHROME1";
    let d = open(p.file(&words(EXPLICIT, &[0, 864, 1064, 1264])));
    assert_eq!(shown(&d, None), [255, 255, 127, 0]);
}

#[test]
fn without_a_window_the_values_of_the_frame_are_used() {
    let mut p = Pic {
        rows: 1,
        cols: 4,
        ..Pic::default()
    };
    // The padding value is left out of the range.
    p.extra = vec![p.num(0x0028, 0x0120, 0)];
    let d = open(p.file(&words(EXPLICIT, &[0, 100, 150, 200])));
    assert_eq!(shown(&d, None), [0, 0, 128, 255]);
}

#[test]
fn a_voi_lookup_table_is_applied_without_a_window() {
    let mut p = Pic {
        rows: 1,
        cols: 4,
        ..Pic::default()
    };
    let descriptor = element(EXPLICIT, 0x0028, 0x3002, "US", &words(EXPLICIT, &[3, 1, 8]));
    let data = element(
        EXPLICIT,
        0x0028,
        0x3006,
        "OW",
        &words(EXPLICIT, &[10, 20, 250]),
    );
    let inner = [descriptor, data].concat();
    let mut sq = vec![0xFE, 0xFF, 0x00, 0xE0];
    sq.extend((inner.len() as u32).to_le_bytes());
    sq.extend(inner);
    p.extra = vec![element(EXPLICIT, 0x0028, 0x3010, "SQ", &sq)];
    let d = open(p.file(&words(EXPLICIT, &[0, 1, 2, 9])));
    assert_eq!(shown(&d, None), [10, 10, 20, 250]);
}

#[test]
fn colour_is_read_interleaved_by_plane_and_subsampled() {
    let p = Pic {
        rows: 1,
        cols: 2,
        samples: 3,
        photometric: "RGB",
        allocated: 8,
        stored: 8,
        ..Pic::default()
    };
    let d = open(p.file(&[1, 2, 3, 4, 5, 6]));
    assert_eq!(rgb(&d), [1, 2, 3, 4, 5, 6]);
    let mut planar = Pic { ..p };
    planar.extra = vec![planar.num(0x0028, 0x0006, 1)];
    let d = open(planar.file(&[1, 4, 2, 5, 3, 6]));
    assert_eq!(rgb(&d), [1, 2, 3, 4, 5, 6]);
    let sub = Pic {
        rows: 1,
        cols: 2,
        samples: 3,
        photometric: "YBR_FULL_422",
        allocated: 8,
        stored: 8,
        ..Pic::default()
    };
    // Y1 Y2 Cb Cr: the two pixels share the chrominance.
    let d = open(sub.file(&[100, 10, 90, 200]));
    assert_eq!(rgb(&d), [201, 62, 33, 111, 0, 0]);
}

#[test]
fn a_palette_maps_the_indices() {
    let mut p = Pic {
        rows: 1,
        cols: 2,
        allocated: 8,
        stored: 8,
        photometric: "PALETTE COLOR",
        ..Pic::default()
    };
    for (c, data) in [[0x1000u16, 0x2000], [0x3000, 0x4000], [0x5000, 0x6000]]
        .iter()
        .enumerate()
    {
        let c = c as u16;
        p.extra.push(element(
            EXPLICIT,
            0x0028,
            0x1101 + c,
            "US",
            &words(EXPLICIT, &[2, 1, 16]),
        ));
        p.extra.push(element(
            EXPLICIT,
            0x0028,
            0x1201 + c,
            "OW",
            &words(EXPLICIT, data),
        ));
    }
    // 0 is under the first mapped value and takes the first entry.
    let d = open(p.file(&[0, 2]));
    assert_eq!(rgb(&d), [0x10, 0x30, 0x50, 0x20, 0x40, 0x60]);
}

#[test]
fn rle_segments_give_high_bytes_first() {
    let p = Pic {
        syntax: RLE,
        ..Pic::default()
    };
    // Two segments of four bytes each, each a literal run.
    let mut frame = vec![0; 64];
    frame[0] = 2;
    frame[4..8].copy_from_slice(&64u32.to_le_bytes());
    frame[8..12].copy_from_slice(&69u32.to_le_bytes());
    frame.extend([3, 1, 0, 0, 0]);
    frame.extend([0xFD, 2]);
    let d = open(p.encapsulated(&[frame.clone(), frame]));
    assert_eq!(gray(&d, 0), [0x0102, 0x0002, 0x0002, 0x0002]);
}

#[test]
fn what_is_not_read_is_named() {
    let p = Pic {
        syntax: "1.2.840.10008.1.2.4.80",
        ..Pic::default()
    };
    let d = open(p.encapsulated(&[vec![0xFF, 0xD8, 0, 0]]));
    assert_eq!(
        d.frame(0).err(),
        Some(Why::Compression("JPEG-LS Lossless".into()))
    );
    let twelve_bit = Pic {
        allocated: 12,
        stored: 12,
        ..Pic::default()
    };
    let d = open(twelve_bit.file(&[0x0F, 0, 0, 0, 0, 0]));
    assert_eq!(
        d.frame(0).err(),
        Some(Why::Layout("12 bits per sample".into()))
    );
    assert!(d.info_json().contains("\"code\":\"layout\""));
}

#[test]
fn one_bit_frames_follow_each_other_without_padding() {
    // Two frames of 3 pixels, the second starting at bit 3; least significant
    // bit first: 101 then 011.
    let p = Pic {
        rows: 1,
        cols: 3,
        allocated: 1,
        stored: 1,
        extra: vec![Pic::default().text(0x0028, 0x0008, "IS", "2")],
        ..Pic::default()
    };
    let d = open(p.file(&[0b0011_0101, 0]));
    assert_eq!(gray(&d, 0), [1, 0, 1]);
    assert_eq!(gray(&d, 1), [0, 1, 1]);
    assert_eq!(shown(&d, None), [255, 0, 255]);
}

#[test]
fn one_bit_frames_are_read_in_compressed_form() {
    let picture = |syntax| Pic {
        syntax,
        rows: 1,
        cols: 3,
        allocated: 1,
        stored: 1,
        ..Pic::default()
    };
    // RLE gives a pixel of 1 bit a byte: one segment, a literal run of 3.
    let p = picture(RLE);
    let mut frame = vec![0; 64];
    frame[0] = 1;
    frame[4] = 64;
    frame.extend([2, 1, 0, 1]);
    let d = open(p.encapsulated(&[frame]));
    assert_eq!(gray(&d, 0), [1, 0, 1]);
    // A deflated frame is the native one: one stored block of one byte.
    let p = picture("1.2.840.10008.1.2.8.1");
    let d = open(p.encapsulated(&[vec![1, 1, 0, 0xFE, 0xFF, 0b110]]));
    assert_eq!(gray(&d, 0), [0, 1, 1]);
}

#[test]
fn colour_of_16_and_32_bits_keeps_its_high_bits() {
    for allocated in [16, 32] {
        let p = Pic {
            rows: 1,
            cols: 2,
            samples: 3,
            photometric: "RGB",
            allocated,
            stored: allocated,
            ..Pic::default()
        };
        let data: Vec<u8> = [0xFFu32, 0x80, 0, 0x12, 0x34, 0x56]
            .iter()
            .flat_map(|&v| {
                let v = v << (allocated - 8);
                v.to_le_bytes()[..usize::from(allocated) / 8].to_vec()
            })
            .collect();
        let d = open(p.file(&data));
        assert_eq!(rgb(&d), [0xFF, 0x80, 0, 0x12, 0x34, 0x56], "{allocated}");
    }
}

#[test]
fn values_of_32_bits_keep_their_sign_or_their_height() {
    for (signed, raw, want) in [
        (0, [0u32, 4_000_000_000], [0.0, 4_000_000_000.0]),
        (1, [(-5i32) as u32, 70_000], [-5.0, 70_000.0]),
    ] {
        let p = Pic {
            rows: 1,
            cols: 2,
            allocated: 32,
            stored: 32,
            signed,
            ..Pic::default()
        };
        let data: Vec<u8> = raw.iter().flat_map(|v| v.to_le_bytes()).collect();
        let d = open(p.file(&data));
        assert_eq!(real(&d, 0), want);
        assert_eq!(shown(&d, None), [0, 255]);
    }
    // RLE: four segments a sample, the high byte first.
    let p = Pic {
        rows: 1,
        cols: 2,
        allocated: 32,
        stored: 32,
        syntax: RLE,
        ..Pic::default()
    };
    let mut frame = vec![0u8; 64];
    frame[0] = 4;
    for k in 0..4u32 {
        frame[4 + 4 * k as usize..][..4].copy_from_slice(&(64 + 3 * k).to_le_bytes());
    }
    for byte in [[1u8, 0], [2, 0], [3, 0], [4, 5]] {
        frame.extend([1, byte[0], byte[1]]);
    }
    let d = open(p.encapsulated(&[frame]));
    assert_eq!(real(&d, 0), [f64::from(0x0102_0304), 5.0]);
}

#[test]
fn floating_point_pixels_are_shown_over_their_range() {
    for (element_number, vr) in [(0x0008, "OF"), (0x0009, "OD")] {
        let p = Pic {
            rows: 1,
            cols: 4,
            allocated: 32,
            stored: 32,
            ..Pic::default()
        };
        let data: Vec<u8> = [0.25f64, 0.5, 0.75, f64::NAN]
            .iter()
            .flat_map(|&v| {
                if vr == "OF" {
                    (v as f32).to_le_bytes().to_vec()
                } else {
                    v.to_le_bytes().to_vec()
                }
            })
            .collect();
        let mut file = p.file(&[]);
        // In place of the empty `Pixel Data`.
        let empty = element(EXPLICIT, 0x7FE0, 0x0010, "OW", &[]).len();
        file.truncate(file.len() - empty);
        file.extend(element(EXPLICIT, 0x7FE0, element_number, vr, &data));
        let d = open(file);
        assert_eq!(real(&d, 0)[..3], [0.25, 0.5, 0.75], "{vr}");
        assert_eq!(shown(&d, None), [0, 128, 255, 0], "{vr}");
        // A window under 1 wide, as asked.
        assert_eq!(shown(&d, Some((0.5, 0.25))), [0, 128, 255, 0], "{vr}");
    }
    // A window of 1 in the file, which parametric maps of 0 to 1 state.
    let p = Pic {
        rows: 1,
        cols: 3,
        allocated: 32,
        stored: 32,
        extra: vec![
            Pic::default().text(0x0028, 0x1050, "DS", "0.5"),
            Pic::default().text(0x0028, 0x1051, "DS", "1"),
        ],
        ..Pic::default()
    };
    let data: Vec<u8> = [0f32, 0.5, 1.0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let mut file = p.file(&[]);
    let empty = element(EXPLICIT, 0x7FE0, 0x0010, "OW", &[]).len();
    file.truncate(file.len() - empty);
    file.extend(element(EXPLICIT, 0x7FE0, 0x0008, "OF", &data));
    assert_eq!(shown(&open(file), None), [0, 128, 255]);
}

#[test]
fn a_segmented_palette_is_expanded() {
    let seg = |el| {
        // Value 10, then a line to 40 in three steps, then the first segment
        // again (at byte 0), which gives 10.
        let words = [0u16, 1, 10, 1, 3, 40, 2, 1, 0, 0];
        let bytes: Vec<u8> = words.iter().flat_map(|w| (w << 8).to_le_bytes()).collect();
        // Opcodes, lengths and offsets are not shifted.
        let mut bytes = bytes;
        for (i, w) in [0usize, 1, 3, 4, 6, 7, 8, 9]
            .iter()
            .zip([0, 1, 1, 3, 2, 1, 0, 0])
        {
            bytes[2 * i..2 * i + 2].copy_from_slice(&u16::to_le_bytes(w));
        }
        element(EXPLICIT, 0x0028, el, "OW", &bytes)
    };
    let descriptor = |el| {
        element(
            EXPLICIT,
            0x0028,
            el,
            "US",
            &[5u16, 0, 16]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>(),
        )
    };
    let p = Pic {
        rows: 1,
        cols: 5,
        allocated: 8,
        stored: 8,
        photometric: "PALETTE COLOR",
        extra: vec![
            descriptor(0x1101),
            descriptor(0x1102),
            descriptor(0x1103),
            seg(0x1221),
            seg(0x1222),
            seg(0x1223),
        ],
        ..Pic::default()
    };
    let d = open(p.file(&[0, 1, 2, 3, 4]));
    let grey = |v: u8| [v, v, v];
    assert_eq!(
        rgb(&d),
        [grey(10), grey(20), grey(30), grey(40), grey(10)].concat()
    );
}

#[test]
fn a_short_file_does_not_give_a_picture_of_what_is_not_there() {
    let p = Pic::default();
    let mut file = p.file(&words(EXPLICIT, &[1, 2, 3, 4]));
    file.truncate(file.len() - 3);
    let d = open(file);
    assert_eq!(
        d.frame(0).err(),
        Some(Why::Damaged("the file ends before this frame"))
    );
    assert!(d.info_json().contains("\"damaged\""));
}

#[test]
fn the_limits_hold_and_zero_turns_them_off() {
    let p = Pic {
        rows: 100,
        cols: 100,
        ..Pic::default()
    };
    let file = p.file(&vec![0; 20_000]);
    let limits = Limits {
        max_frame_bytes: 1000,
        ..Limits::default()
    };
    let d = Dicom::open(file.clone(), limits).unwrap();
    assert_eq!(d.frame(0).err(), Some(Why::TooLarge));
    let off = Limits {
        max_frame_bytes: 0,
        ..Limits::default()
    };
    assert!(Dicom::open(file.clone(), off).unwrap().frame(0).is_ok());
    let few = Limits {
        max_elements: 3,
        ..Limits::default()
    };
    assert!(
        Dicom::open(file, few)
            .unwrap()
            .info_json()
            .contains("\"elements\"")
    );
    let deflated = Pic {
        syntax: DEFLATED,
        rows: 100,
        cols: 100,
        ..Pic::default()
    };
    let file = deflated.file(&vec![0; 20_000]);
    let small = Limits {
        max_inflated: 5000,
        ..Limits::default()
    };
    assert_eq!(
        Dicom::open(file, small).err(),
        Some(Why::Damaged("the deflated data set"))
    );
}

#[test]
fn only_technical_elements_are_listed_unfolded() {
    let d = open(Pic::default().file(&words(EXPLICIT, &[0; 4])));
    let json = d.info_json();
    assert!(
        json.contains("[0,\"0028,0010\",\"Rows\",\"2\",1]"),
        "{json}"
    );
    assert!(
        json.contains("[0,\"0010,0010\",\"Patient's Name\",\"Doe^Jane\",0]"),
        "{json}"
    );
}

#[test]
fn an_encapsulated_document_is_handed_over() {
    let p = Pic::default();
    let set = [
        p.text(0x0008, 0x0016, "UI", "1.2.840.10008.5.1.4.1.1.104.1"),
        element(EXPLICIT, 0x0042, 0x0011, "OB", b"%PDF-1.7 x\n"),
        p.text(0x0042, 0x0012, "LO", "application/pdf"),
    ]
    .concat();
    let d = open(p.wrap(&set));
    let (mime, bytes) = d.document().unwrap();
    assert_eq!(mime, "application/pdf");
    assert_eq!(bytes, b"%PDF-1.7 x\n");
    assert!(d.info_json().contains("\"code\":\"no_picture\""));
}

fn fixture(name: &str) -> Dicom {
    let path = format!("{}/tests/fixtures/dicom/{name}", env!("CARGO_MANIFEST_DIR"));
    open(std::fs::read(path).unwrap())
}

/// The colour in the middle of each of the four 8x8 blocks of the 16x16 test
/// pictures, against what pydicom reads.
fn blocks(name: &str) -> [[u8; 3]; 4] {
    let data = rgb(&fixture(name));
    [(4, 4), (12, 4), (4, 12), (12, 12)].map(|(x, y)| {
        let at = (y * 16 + x) * 3;
        [data[at], data[at + 1], data[at + 2]]
    })
}

fn near(got: [[u8; 3]; 4], want: [[u8; 3]; 4]) {
    for (g, w) in got.iter().flatten().zip(want.iter().flatten()) {
        assert!(g.abs_diff(*w) <= 2, "{got:?} is not {want:?}");
    }
}

#[test]
fn jpeg_colour_comes_out_as_the_file_says_it_is_stored() {
    let want = [[230, 20, 20], [20, 200, 40], [30, 40, 220], [128, 128, 128]];
    // Luminance and chrominance, converted.
    near(blocks("jpeg-ybr.dcm"), want);
    // Stored as RGB with an Adobe marker that says so: not converted.
    near(blocks("jpeg-rgb.dcm"), want);
}

/// The retired transfer syntaxes of arithmetic coding, and a baseline frame of the
/// same coefficients.
#[test]
fn an_arithmetic_coded_jpeg_is_read() {
    let read = |syntax, name: &str| {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/images");
        let file = std::fs::read(format!("{dir}/{name}")).unwrap();
        let p = Pic {
            syntax,
            rows: 40,
            cols: 48,
            samples: 3,
            photometric: "YBR_FULL_422",
            allocated: 8,
            stored: 8,
            ..Pic::default()
        };
        rgb(&open(p.encapsulated(&[file])))
    };
    let baseline = read("1.2.840.10008.1.2.4.50", "luma-2x2-interleaved.jpg");
    for (syntax, name) in [
        ("1.2.840.10008.1.2.4.52", "arithmetic.jpg"),
        ("1.2.840.10008.1.2.4.56", "arithmetic-progressive.jpg"),
    ] {
        assert!(read(syntax, name) == baseline, "{name}");
    }
}

#[test]
fn lossless_jpeg_gives_every_value() {
    let want: Vec<i32> = (0..256).map(|i| (i * 997) % 4096).collect();
    assert_eq!(gray(&fixture("lossless.dcm"), 0), want);
}

#[test]
fn a_jpeg_2000_is_read_as_signed_when_the_data_set_says_so() {
    let want: Vec<i32> = (0..256)
        .map(|i| i32::from(((i * 4999) % 65536) as u16 as i16))
        .collect();
    assert_eq!(gray(&fixture("j2k-signed.dcm"), 0), want);
}

#[test]
fn a_file_cut_inside_its_fragments_gives_no_picture() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dicom/lossless.dcm"
    );
    let file = std::fs::read(path).unwrap();
    let cut = |less: usize| open(file[..file.len() - less].to_vec());
    let d = cut(200);
    assert!(d.frame(0).is_err());
    assert!(d.info_json().contains("\"damaged\""));
    // The delimiter after the last fragment is missing.
    assert!(cut(8).info_json().contains("\"damaged\""));
}

#[test]
fn a_frame_whose_data_ends_early_says_so() {
    let cut = |d: &Dicom| {
        let frame = d.frame(0).unwrap();
        d.render(&frame, 0, None).cut
    };
    for name in ["jpeg-ybr.dcm", "jpeg-rgb.dcm", "j2k-signed.dcm"] {
        assert!(!cut(&fixture(name)), "{name}");
    }
    assert!(!cut(&fixture("lossless.dcm")));
    // The last bytes of the picture gone, the fragment around them whole.
    let short = |name: &str, less: usize| {
        let path = format!("{}/tests/fixtures/dicom/{name}", env!("CARGO_MANIFEST_DIR"));
        let mut file = std::fs::read(path).unwrap();
        let at = file.windows(2).rposition(|w| w == [0xFF, 0xD9]).unwrap() + 2;
        file[at - less..at].fill(0);
        open(file)
    };
    for name in ["jpeg-ybr.dcm", "jpeg-rgb.dcm"] {
        assert!(cut(&short(name, 6)), "{name}");
    }
}

#[test]
fn a_jpeg_2000_frame_cut_short_says_so() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dicom/j2k-signed.dcm"
    );
    let mut file = std::fs::read(path).unwrap();
    // The one fragment made shorter, with the end of the sequence after it.
    let soc = file
        .windows(4)
        .position(|w| w == [0xFF, 0x4F, 0xFF, 0x51])
        .unwrap();
    let len = u32::from_le_bytes(file[soc - 4..soc].try_into().unwrap());
    let kept = (len as usize - 100) & !1;
    let tail = file[soc + len as usize..].to_vec();
    file[soc - 4..soc].copy_from_slice(&(kept as u32).to_le_bytes());
    file.truncate(soc + kept);
    file.extend(tail);
    let d = open(file);
    let frame = d.frame(0).unwrap();
    assert!(d.render(&frame, 0, None).cut);
}

/// Every component of the stream is decoded, whatever the data set says.
#[test]
fn the_components_of_a_jpeg_2000_count_against_the_limit() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/images/layout-5comps.j2k"
    );
    let stream = std::fs::read(path).unwrap();
    let side = |at: usize| u32::from_be_bytes(stream[at..at + 4].try_into().unwrap()) as u16;
    let (cols, rows) = (side(8), side(12));
    let p = Pic {
        syntax: "1.2.840.10008.1.2.4.90",
        rows,
        cols,
        allocated: 8,
        stored: 8,
        ..Pic::default()
    };
    let one = u64::from(rows) * u64::from(cols) * 8;
    let frame = |max_frame_bytes| {
        let limits = Limits {
            max_frame_bytes,
            ..Limits::default()
        };
        let file = p.encapsulated(std::slice::from_ref(&stream));
        Dicom::open(file, limits).unwrap().frame(0).err()
    };
    assert_eq!(frame(5 * one - 1), Some(Why::TooLarge));
    assert_eq!(frame(0), Some(Why::Damaged("JPEG 2000 data")));
}

#[test]
fn a_size_from_the_file_alone_allocates_nothing() {
    let p = Pic {
        rows: 65535,
        cols: 65535,
        ..Pic::default()
    };
    let d = open(p.file(&[0; 8]));
    assert_eq!(d.frame(0).err(), Some(Why::TooLarge));
}
