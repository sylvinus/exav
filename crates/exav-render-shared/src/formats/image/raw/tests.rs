use super::*;

/// A JPEG stream's headers: SOI, a frame of `sof` marker, a scan, `scan`
/// entropy bytes, EOI.
fn stream(sof: u8, precision: u8, w: u16, h: u16, components: u8, scan: &[u8]) -> Vec<u8> {
    let mut d = vec![0xFF, 0xD8, 0xFF, sof];
    d.extend_from_slice(&(8 + 3 * u16::from(components)).to_be_bytes());
    d.push(precision);
    d.extend_from_slice(&h.to_be_bytes());
    d.extend_from_slice(&w.to_be_bytes());
    d.push(components);
    for c in 0..components {
        d.extend_from_slice(&[c + 1, 0x11, 0]);
    }
    d.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0, 0]);
    d.extend_from_slice(scan);
    d.extend_from_slice(&[0xFF, 0xD9]);
    d
}

fn baseline(w: u16, h: u16) -> Vec<u8> {
    stream(0xC0, 8, w, h, 3, &[1, 2, 3])
}

/// A 3 by 2 picture, a pixel per number, as 2-channel pixels.
fn picture() -> Pixels {
    Pixels {
        width: 3,
        height: 2,
        channels: Channels::LumaAlpha,
        samples: Samples::U8(vec![1, 11, 2, 12, 3, 13, 4, 14, 5, 15, 6, 16]),
    }
}

fn luma(p: &Pixels) -> Vec<u8> {
    let Samples::U8(v) = &p.samples else {
        panic!("8-bit")
    };
    v.chunks(2).map(|c| c[0]).collect()
}

/// Exif's eight orientations of
///
///     1 2 3
///     4 5 6
///
/// written out by hand.
#[test]
fn orientation_turns_pixels_as_exif_defines_it() {
    let cases: [(u8, (u32, u32), [u8; 6]); 8] = [
        (1, (3, 2), [1, 2, 3, 4, 5, 6]),
        (2, (3, 2), [3, 2, 1, 6, 5, 4]),
        (3, (3, 2), [6, 5, 4, 3, 2, 1]),
        (4, (3, 2), [4, 5, 6, 1, 2, 3]),
        (5, (2, 3), [1, 4, 2, 5, 3, 6]),
        (6, (2, 3), [4, 1, 5, 2, 6, 3]),
        (7, (2, 3), [6, 3, 5, 2, 4, 1]),
        (8, (2, 3), [3, 6, 2, 5, 1, 4]),
    ];
    for (o, size, want) in cases {
        let p = orient(picture(), o);
        assert_eq!((p.width, p.height), size, "orientation {o}");
        assert_eq!(luma(&p), want, "orientation {o}");
        // The second channel travels with its pixel.
        let Samples::U8(v) = &p.samples else { panic!() };
        assert!(v.chunks(2).all(|c| c[1] == c[0] + 10), "orientation {o}");
    }
}

#[test]
fn orientation_leaves_other_values_and_other_depths_alone() {
    for o in [0, 9, 200] {
        assert_eq!(orient(picture(), o), picture());
    }
    let wide = Pixels {
        width: 2,
        height: 1,
        channels: Channels::Luma,
        samples: Samples::U16(vec![1, 2]),
    };
    assert_eq!(orient(wide.clone(), 3), wide);
}

/// One 64 by 48 JPEG of the fixtures (tests/fixtures/raw/make.py).
fn good_jpeg() -> Vec<u8> {
    let raf: &[u8] =
        include_bytes!("../../../../../exav-render/tests/fixtures/raw/fujifilm-o1.raf");
    let at = 160;
    let mut len = 0;
    reader::pictures(&raf, Kind::Raf, None, &mut |_| true, &mut |c| {
        if let Source::Jpeg { at: a, len: l } = c.source
            && a == at
        {
            len = l;
        }
        true
    });
    assert!(len > 0, "the fixture holds a stream at {at}");
    raf[at..at + len].to_vec()
}

/// A Fujifilm-signed file of `broken` larger streams that parse and do not
/// decode (no tables), then a good smaller one.
fn file_with_broken_streams(broken: usize) -> Vec<u8> {
    let mut d = b"FUJIFILMCCD-RAW ".to_vec();
    for _ in 0..broken {
        d.extend_from_slice(&stream(0xC0, 8, 100, 100, 3, &[1, 2, 3, 4]));
        d.extend_from_slice(&[0; 8]);
    }
    d.extend_from_slice(&good_jpeg());
    d
}

#[test]
fn a_few_previews_are_tried_before_giving_up() {
    // Seven that fail, then the good one: the eighth try.
    let (p, info) = preview(&file_with_broken_streams(MAX_TRIES - 1), DECODE_MAX).unwrap();
    assert_eq!((p.width, p.height, info.found), (64, 48, MAX_TRIES));
    // The ninth is not tried.
    assert_eq!(
        preview(&file_with_broken_streams(MAX_TRIES), DECODE_MAX).err(),
        Some(Error::Undecodable)
    );
}

#[test]
fn a_preview_still_decoding_at_the_deadline_is_given_up() {
    let mut d = b"FUJIFILMCCD-RAW ".to_vec();
    d.extend(include_bytes!(
        "../../../../../exav-render/tests/fixtures/images/progressive-2000.jpg"
    ));
    d.extend(good_jpeg());
    let read = |time| {
        let deadline = Instant::now() + std::time::Duration::from_secs(time);
        decode_until(&d, DECODE_MAX, Some(deadline)).map(|p| p.width)
    };
    assert_eq!(read(3600), Ok(2000));
    assert_eq!(read(0), Err(Error::OutOfTime));
}

/// A preview over the budget is not a try: the ones under it still are.
#[test]
fn previews_over_the_budget_do_not_count_as_tries() {
    let (p, _) = preview(&file_with_broken_streams(MAX_TRIES + 3), 64 * 48 * 4).unwrap();
    assert_eq!((p.width, p.height), (64, 48));
}

#[test]
fn only_so_many_previews_are_kept() {
    let mut d = b"FUJIFILMCCD-RAW ".to_vec();
    for _ in 0..MAX_FOUND + 6 {
        d.extend_from_slice(&baseline(8, 8));
    }
    let opened = opened(&d).unwrap();
    assert_eq!(candidates(&d, &opened).len(), MAX_FOUND);
}

/// A little-endian TIFF of one directory of `entries` (tag, type, count,
/// value), all inline, whose next directory is `next`.
fn one_directory(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
    let mut d = b"II*\0\x08\0\0\0".to_vec();
    d.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for &(tag, typ, count, value) in entries {
        d.extend_from_slice(&tag.to_le_bytes());
        d.extend_from_slice(&typ.to_le_bytes());
        d.extend_from_slice(&count.to_le_bytes());
        d.extend_from_slice(&value.to_le_bytes());
    }
    d.extend_from_slice(&next.to_le_bytes());
    d
}

#[test]
fn only_so_many_directories_are_read() {
    // Each of 200 directories points at the next, and at itself.
    let mut d = b"II*\0\x08\0\0\0".to_vec();
    for k in 0..200u32 {
        let at = 8 + k * 18;
        d.extend_from_slice(&1u16.to_le_bytes());
        // One entry: SubIFDs (LONG, 1) pointing at this directory.
        d.extend_from_slice(&0x14Au16.to_le_bytes());
        d.extend_from_slice(&4u16.to_le_bytes());
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&at.to_le_bytes());
        d.extend_from_slice(&(at + 18).to_le_bytes());
    }
    let scan = reader::scan(&&d[..], TABLES, &mut meter()).unwrap();
    assert!(scan.stopped);
    assert_eq!(scan.ifds.len(), MAX_IFDS);
}

/// A 2 by 1 uncompressed RGB DNG whose one strip has, or lacks, its byte count.
fn rgb_dng(with_count: bool) -> Vec<u8> {
    rgb_dng_edited(with_count, |_| {})
}

/// [`rgb_dng`] with its entries changed by `edit` before they are written.
fn rgb_dng_edited(with_count: bool, edit: impl Fn(&mut [(u16, u16, u32, u32)])) -> Vec<u8> {
    let n: u16 = if with_count { 9 } else { 8 };
    let bits_at = 8 + 2 + u32::from(n) * 12 + 4;
    let data_at = bits_at + 6;
    let mut entries: Vec<(u16, u16, u32, u32)> = vec![
        (0x100, 4, 1, 2),
        (0x101, 4, 1, 1),
        (0x102, 3, 3, bits_at),
        (0x103, 3, 1, 1),
        (0x106, 3, 1, 2),
        (0x111, 4, 1, data_at),
        (0x115, 3, 1, 3),
        (0xC612, 1, 4, 0x0000_0401),
    ];
    if with_count {
        entries.push((0x117, 4, 1, 6));
    }
    edit(&mut entries);
    let mut d = one_directory(&entries, 0);
    d.extend_from_slice(&[8, 0, 8, 0, 8, 0]);
    d.extend_from_slice(&[10, 20, 30, 40, 50, 60]);
    d
}

/// 16-bit samples that stay low (a sensor's counts) are scaled to the largest
/// of them, not shown by their all-zero high byte.
#[test]
fn a_16_bit_preview_of_low_values_is_not_black() {
    let shown = |values: [u16; 6]| {
        let mut d = rgb_dng_edited(true, |e| {
            for x in e.iter_mut().filter(|x| x.0 == 0x117) {
                x.3 = 12;
            }
        });
        // BitsPerSample 16, 16, 16, then the strip.
        let end = d.len();
        d.truncate(end - 12);
        d.extend_from_slice(&[16, 0, 16, 0, 16, 0]);
        d.extend(values.iter().flat_map(|v| v.to_le_bytes()));
        preview(&d, DECODE_MAX).unwrap().0.samples
    };
    assert_eq!(
        shown([0, 1060, 530, 1060, 0, 53]),
        Samples::U8(vec![0, 255, 188, 255, 0, 63])
    );
    // Values that use the range keep their high byte.
    assert_eq!(
        shown([0, 65535, 0x8000, 0x1234, 0, 256]),
        Samples::U8(vec![0, 255, 128, 18, 0, 1])
    );
}

/// A small preview of a larger photograph is marked as a thumbnail.
#[test]
fn a_thumbnail_of_a_larger_photo_says_so() {
    let small = |width: u32| {
        let d = rgb_dng_edited(true, |e| {
            // The Exif width of the photo, in place of the strip's byte count
            // (which a single strip may leave out).
            for x in e.iter_mut().filter(|x| x.0 == 0x117) {
                *x = (0xA002, 4, 1, width);
            }
        });
        preview(&d, DECODE_MAX).unwrap().1.thumbnail
    };
    assert!(small(6000));
    assert!(!small(2));
}

/// The conditions an uncompressed preview is read under: each, left out, gives
/// the picture; broken, there is none.
#[test]
fn an_uncompressed_preview_is_read_only_as_chunky_untiled_uncompressed_strips() {
    assert!(preview(&rgb_dng(true), DECODE_MAX).is_ok());
    let none = |d: Vec<u8>, what: &str| {
        assert_eq!(
            preview(&d, DECODE_MAX).err(),
            Some(Error::NoPreview),
            "{what}"
        );
    };
    // Tiles, not strips.
    none(
        rgb_dng_edited(true, |e| {
            for x in e.iter_mut() {
                match x.0 {
                    0x111 => x.0 = 0x144,
                    0x117 => x.0 = 0x145,
                    _ => {}
                }
            }
        }),
        "tiled",
    );
    // A byte count of a type that is not read: the strip is not trusted.
    none(
        rgb_dng_edited(true, |e| {
            for x in e.iter_mut().filter(|x| x.0 == 0x117) {
                x.1 = 5;
            }
        }),
        "byte count of a rational",
    );
    // LZW, not bytes.
    none(
        rgb_dng_edited(true, |e| {
            for x in e.iter_mut().filter(|x| x.0 == 0x103) {
                x.3 = 5;
            }
        }),
        "compressed",
    );
}

#[test]
fn a_single_strip_may_leave_out_its_byte_count() {
    for with_count in [true, false] {
        let (p, info) = preview(&rgb_dng(with_count), DECODE_MAX).unwrap();
        assert_eq!(
            (p.width, p.height, info.jpeg),
            (2, 1, false),
            "{with_count}"
        );
        assert_eq!(p.samples, Samples::U8(vec![10, 20, 30, 40, 50, 60]));
    }
}

/// A Fujifilm-signed file whose preview is `rgb` all over, with a segment of
/// `body` after its start marker.
#[cfg(feature = "icc")]
fn preview_with(rgb: [u8; 3], marker: u8, body: &[u8]) -> Vec<u8> {
    let jpeg = super::build::jpeg(8, 8, &rgb.repeat(64));
    let mut file = b"FUJIFILMCCD-RAW ".to_vec();
    file.extend_from_slice(&jpeg[..2]);
    file.extend([0xFF, marker]);
    file.extend((body.len() as u16 + 2).to_be_bytes());
    file.extend_from_slice(body);
    file.extend_from_slice(&jpeg[2..]);
    file
}

#[cfg(feature = "icc")]
fn shown(file: &[u8]) -> Vec<u8> {
    match decode(file, DECODE_MAX).unwrap().samples {
        Samples::U8(v) => v[..3].to_vec(),
        other => panic!("not 8-bit: {other:?}"),
    }
}

#[cfg(feature = "icc")]
#[test]
fn a_preview_is_shown_by_its_icc_profile() {
    use super::super::colour::tests::red_is_green;
    let mut body = b"ICC_PROFILE\0\x01\x01".to_vec();
    body.extend(red_is_green());
    let v = shown(&preview_with([255, 0, 0], 0xE2, &body));
    assert!(v[0] < 40 && v[1] > 215, "{v:?}");
}

#[cfg(feature = "icc")]
#[test]
fn a_preview_whose_exif_names_adobe_rgb_is_converted() {
    // Exif, whose directory points at an interoperability directory.
    let exif = |index: &[u8; 4]| {
        let mut t = super::build::Tiff::new(true, 42);
        let interop = vec![t.byte(1, index)];
        let interop = t.ifd(interop, 0);
        let sub = vec![t.long(0xA005, &[interop])];
        let sub = t.ifd(sub, 0);
        let first = vec![t.long(0x8769, &[sub])];
        let first = t.ifd(first, 0);
        let mut body = b"Exif\0\0".to_vec();
        body.extend(t.finish(first));
        body
    };
    let colour = [100, 200, 100];
    let srgb = shown(&preview_with(colour, 0xE1, &exif(b"R98\0")));
    let adobe = shown(&preview_with(colour, 0xE1, &exif(b"R03\0")));
    assert!(srgb[0].abs_diff(100) < 5, "{srgb:?}");
    assert!(adobe[0] < 60 && adobe[1] > 195, "{adobe:?}");
}
