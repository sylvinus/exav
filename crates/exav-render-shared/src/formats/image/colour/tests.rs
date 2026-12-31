//! Small pictures with small profiles, all written here.

use super::super::{Channels, Format, Pixels, Samples, decode, decode_any};

const MAX: u64 = 1 << 24;

/// A profile of `tags` in the device space `space`, with connection space `pcs`.
fn profile(space: &[u8; 4], pcs: &[u8; 4], tags: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut header = [0u8; 128];
    header[8..12].copy_from_slice(&0x0240_0000u32.to_be_bytes());
    header[12..16].copy_from_slice(b"mntr");
    header[16..20].copy_from_slice(space);
    header[20..24].copy_from_slice(pcs);
    header[36..40].copy_from_slice(b"acsp");
    // The illuminant, D50.
    for (i, v) in [0.9642, 1.0, 0.8249].into_iter().enumerate() {
        header[68 + 4 * i..][..4].copy_from_slice(&fixed(v));
    }
    let mut out = header.to_vec();
    out.extend((tags.len() as u32).to_be_bytes());
    let mut at = 128 + 4 + 12 * tags.len();
    for (tag, data) in tags {
        out.extend_from_slice(*tag);
        out.extend((at as u32).to_be_bytes());
        out.extend((data.len() as u32).to_be_bytes());
        at += data.len().next_multiple_of(4);
    }
    for (_, data) in tags {
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    let size = out.len() as u32;
    out[..4].copy_from_slice(&size.to_be_bytes());
    out
}

/// A number as `s15Fixed16Number`.
fn fixed(v: f64) -> [u8; 4] {
    ((v * 65536.0).round() as i32).to_be_bytes()
}

fn xyz(v: [f64; 3]) -> Vec<u8> {
    let mut out = b"XYZ \0\0\0\0".to_vec();
    v.into_iter().for_each(|v| out.extend(fixed(v)));
    out
}

/// A `curveType` of one gamma.
fn gamma(g: f64) -> Vec<u8> {
    let mut out = b"curv\0\0\0\0\0\0\0\x01".to_vec();
    out.extend(((g * 256.0).round() as u16).to_be_bytes());
    out
}

/// An RGB profile with sRGB's primaries, red and green exchanged: pure red is
/// shown green.
pub(in super::super) fn red_is_green() -> Vec<u8> {
    profile(
        b"RGB ",
        b"XYZ ",
        &[
            (b"rXYZ", xyz([0.3851, 0.7169, 0.0971])),
            (b"gXYZ", xyz([0.4361, 0.2225, 0.0139])),
            (b"bXYZ", xyz([0.1431, 0.0606, 0.7141])),
            (b"rTRC", gamma(2.2)),
            (b"gTRC", gamma(2.2)),
            (b"bTRC", gamma(2.2)),
        ],
    )
}

/// A grey profile of linear samples.
fn linear_grey() -> Vec<u8> {
    profile(b"GRAY", b"XYZ ", &[(b"kTRC", gamma(1.0))])
}

/// A CMYK profile (`lut16Type`) by which every ink is red.
fn every_ink_is_red() -> Vec<u8> {
    let mut lut = b"mft2\0\0\0\0\x04\x03\x02\0".to_vec();
    for v in [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0] {
        lut.extend(fixed(v));
    }
    lut.extend([0, 2, 0, 2]);
    for _ in 0..4 {
        lut.extend([0, 0, 0xFF, 0xFF]);
    }
    // sRGB red in the 16-bit Lab of version 2: L* 53.2, a* 80, b* 67.
    let red = [34_726u16, 53_248, 49_920];
    for _ in 0..16 {
        red.iter().for_each(|v| lut.extend(v.to_be_bytes()));
    }
    for _ in 0..3 {
        lut.extend([0, 0, 0xFF, 0xFF]);
    }
    profile(b"CMYK", b"Lab ", &[(b"A2B0", lut)])
}

/// A TIFF of one uncompressed strip, `entries` of `(tag, type, values)`.
fn tiff(width: u16, height: u16, strip: &[u8], entries: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let mut all = vec![
        (256, 3, width.to_le_bytes().to_vec()),
        (257, 3, height.to_le_bytes().to_vec()),
        (259, 3, vec![1, 0]),
        (273, 4, 8u32.to_le_bytes().to_vec()),
        (278, 3, height.to_le_bytes().to_vec()),
        (279, 4, (strip.len() as u32).to_le_bytes().to_vec()),
    ];
    // An entry given replaces the default of its tag.
    all.retain(|e| !entries.iter().any(|g| g.0 == e.0));
    all.extend(entries.iter().cloned());
    all.sort_by_key(|e| e.0);
    let mut out = b"II*\0\0\0\0\0".to_vec();
    out.extend_from_slice(strip);
    out.resize(out.len().next_multiple_of(2), 0);
    let mut table = (all.len() as u16).to_le_bytes().to_vec();
    for (tag, kind, values) in &all {
        let size = match kind {
            3 => 2,
            4 => 4,
            _ => 1,
        };
        table.extend(tag.to_le_bytes());
        table.extend(kind.to_le_bytes());
        table.extend(((values.len() / size) as u32).to_le_bytes());
        if values.len() <= 4 {
            let mut inline = values.clone();
            inline.resize(4, 0);
            table.extend(inline);
        } else {
            table.extend((out.len() as u32).to_le_bytes());
            out.extend_from_slice(values);
            out.resize(out.len().next_multiple_of(2), 0);
        }
    }
    table.extend([0; 4]);
    let at = out.len() as u32;
    out[4..8].copy_from_slice(&at.to_le_bytes());
    out.extend(table);
    out
}

/// The entries of an image of `bits`-bit samples, `count` to a pixel, with
/// `photometric` and a profile.
fn image(bits: u16, count: u16, photometric: u16, icc: &[u8]) -> Vec<(u16, u16, Vec<u8>)> {
    vec![
        (
            258,
            3,
            (0..count).flat_map(|_| bits.to_le_bytes()).collect(),
        ),
        (262, 3, photometric.to_le_bytes().to_vec()),
        (277, 3, count.to_le_bytes().to_vec()),
        (34675, 7, icc.to_vec()),
    ]
}

fn rgb_tiff(icc: &[u8]) -> Vec<u8> {
    tiff(2, 1, &[255, 0, 0, 255, 0, 0], &image(8, 3, 2, icc))
}

fn u8s(p: &Pixels) -> &[u8] {
    match &p.samples {
        Samples::U8(v) => v,
        other => panic!("not 8-bit: {other:?}"),
    }
}

/// That every pixel of `p` is green: the red of the file through
/// [`red_is_green`].
pub(in super::super) fn assert_green(p: &Pixels) {
    let n = p.channels.count();
    for px in u8s(p).chunks(n) {
        assert!(px[0] < 40 && px[1] > 215 && px[2] < 40, "{px:?}");
    }
}

#[test]
fn a_tiff_is_shown_by_its_profile_and_hashed_without() {
    let file = rgb_tiff(&red_is_green());
    assert_green(&decode_any(&file, MAX).unwrap());
    let hashed = decode(&file, Format::Tiff, MAX).unwrap();
    assert_eq!(u8s(&hashed), [255, 0, 0, 255, 0, 0]);
}

/// Planar rows the hashing decoder refuses, so that the hash is of the
/// reading that shows them.
#[test]
fn a_tiff_only_the_viewer_reads_is_hashed_without_its_profile() {
    let longs = |v: [u32; 3]| v.into_iter().flat_map(u32::to_le_bytes).collect();
    let mut entries = image(8, 3, 2, &red_is_green());
    entries.extend([
        // Planar: a strip for each band.
        (284, 3, vec![2, 0]),
        (273, 4, longs([8, 10, 12])),
        (279, 4, longs([2, 2, 2])),
    ]);
    // A red pixel and a green one: a picture of one colour is not hashed.
    let file = tiff(2, 1, &[255, 0, 0, 255, 0, 0], &entries);
    let shown = decode_any(&file, MAX).unwrap();
    let v = u8s(&shown);
    assert!(v[0] < 40 && v[1] > 215 && v[3] > 215 && v[4] < 40, "{v:?}");
    let hashed = decode(&file, Format::Tiff, MAX).unwrap();
    assert_eq!(u8s(&hashed), [255, 0, 0, 0, 255, 0]);
}

#[test]
fn a_grey_tiff_of_16_bits_is_converted_at_16_bits() {
    let half = 0x8000u16.to_le_bytes();
    let file = tiff(1, 1, &half, &image(16, 1, 1, &linear_grey()));
    let p = decode_any(&file, MAX).unwrap();
    assert_eq!(p.channels, Channels::Luma);
    let Samples::U16(v) = p.samples else {
        panic!("not 16-bit");
    };
    // Linear half is 188 of 255 in sRGB.
    assert!(
        (188 * 257 - 300..188 * 257 + 300).contains(&i32::from(v[0])),
        "{v:?}"
    );
}

#[test]
fn a_cmyk_tiff_is_converted_by_its_profile() {
    let icc = every_ink_is_red();
    for (bits, strip) in [
        (8, vec![255, 0, 0, 0]),
        (16, vec![255, 255, 0, 0, 0, 0, 0, 0]),
    ] {
        let file = tiff(1, 1, &strip, &image(bits, 4, 5, &icc));
        let p = decode_any(&file, MAX).unwrap();
        let v = u8s(&p);
        assert!(v[0] > 230 && v[1] < 40 && v[2] < 40, "{bits}: {v:?}");
    }
}

#[test]
fn a_damaged_or_unfit_profile_is_ignored() {
    let mut damaged = red_is_green();
    damaged.truncate(150);
    for icc in [damaged, linear_grey(), every_ink_is_red()] {
        // Values that every curve and matrix would move.
        let samples = [128, 100, 60, 60, 100, 128];
        let file = tiff(2, 1, &samples, &image(8, 3, 2, &icc));
        let p = decode_any(&file, MAX).unwrap();
        assert_eq!(u8s(&p), samples);
    }
}

#[test]
fn a_v5_bmp_is_shown_by_its_embedded_profile() {
    let icc = red_is_green();
    let mut file = b"BM".to_vec();
    let size = 14 + 124 + 4 + icc.len() as u32;
    file.extend(size.to_le_bytes());
    file.extend([0; 4]);
    file.extend((14u32 + 124).to_le_bytes());
    let mut header = [0u8; 124];
    header[..4].copy_from_slice(&124u32.to_le_bytes());
    header[4..8].copy_from_slice(&1u32.to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&[1, 0, 32, 0]);
    header[56..60].copy_from_slice(&u32::from_be_bytes(*b"MBED").to_le_bytes());
    header[112..116].copy_from_slice(&(124u32 + 4).to_le_bytes());
    header[116..120].copy_from_slice(&(icc.len() as u32).to_le_bytes());
    file.extend(header);
    // Blue, green, red.
    file.extend([0, 0, 255, 0]);
    file.extend(&icc);
    assert_green(&decode_any(&file, MAX).unwrap());
}

/// The JP2 file `plain` with the enumerated colour space of its colour box
/// replaced by `icc` (method 2, a restricted ICC profile).
#[cfg(feature = "jp2")]
fn jp2_with(plain: &[u8], icc: Vec<u8>) -> Vec<u8> {
    let mut file = plain.to_vec();
    let find = |file: &[u8], name: &[u8]| file.windows(4).position(|w| w == name).unwrap() - 4;
    let (header, colour) = (find(&file, b"jp2h"), find(&file, b"colr"));
    let mut body = b"colr\x02\0\0".to_vec();
    body.extend(icc);
    let mut boxed = (body.len() as u32 + 4).to_be_bytes().to_vec();
    boxed.extend(body);
    let grown = boxed.len() - 15;
    file.splice(colour..colour + 15, boxed);
    let length = u32::from_be_bytes(file[header..header + 4].try_into().unwrap());
    file[header..header + 4].copy_from_slice(&(length + grown as u32).to_be_bytes());
    file
}

#[cfg(feature = "jp2")]
#[test]
fn a_jp2_of_16_bits_is_converted_at_16_bits() {
    // 2x2 of 0x8000.
    let plain = include_bytes!("../../../../../exav-render/tests/fixtures/images/grey16.jp2");
    let p = decode_any(&jp2_with(plain, linear_grey()), MAX).unwrap();
    assert_eq!(p.channels, Channels::Luma);
    let Samples::U16(v) = p.samples else {
        panic!("not 16-bit");
    };
    assert!(
        (188 * 257 - 300..188 * 257 + 300).contains(&i32::from(v[0])),
        "{v:?}"
    );
}

#[cfg(feature = "jp2")]
#[test]
fn a_jp2_is_shown_by_the_profile_of_its_colour_box() {
    let plain = include_bytes!("../../../../../exav-render/tests/fixtures/images/rgba.jp2");
    let file = jp2_with(plain, red_is_green());
    let p = decode_any(&file, MAX).unwrap();
    let before = decode_any(plain, MAX).unwrap();
    assert_eq!(p.channels, Channels::Rgba);
    for (now, was) in u8s(&p).chunks(4).zip(u8s(&before).chunks(4)) {
        // Red and green exchanged, alpha kept.
        assert!(
            now[0].abs_diff(was[1]) < 40 && now[1].abs_diff(was[0]) < 40,
            "{was:?} {now:?}"
        );
        assert_eq!(now[3], was[3]);
    }
    assert_ne!(u8s(&p), u8s(&before));
    let hashed = decode(&file, Format::Jpeg2000, MAX).unwrap();
    assert_eq!(
        u8s(&hashed),
        u8s(&decode(plain, Format::Jpeg2000, MAX).unwrap())
    );
}

#[cfg(feature = "jxl")]
#[test]
fn a_jxl_in_display_p3_is_shown_in_srgb() {
    // 4x4 of (100, 200, 100) in Display P3, which the file names by number.
    let file = include_bytes!("../../../../../exav-render/tests/fixtures/images/display-p3.jxl");
    let p = decode_any(file, MAX).unwrap();
    let v = u8s(&p);
    assert!(v[0] < 75 && v[1] > 200 && v[3] == 255, "{v:?}");
    let hashed = decode(file, Format::Jxl, MAX).unwrap();
    assert_eq!(u8s(&hashed)[..4], [100, 200, 100, 255]);
}
