//! Developing sensor data: the lossless JPEG decoder, DNG, and the makers'
//! own layouts, on files written by `build` from the specifications.

use super::build::{self, Dng, QUADRANTS, srgb8};
use super::*;

fn develop_bytes(data: &[u8]) -> Result<Pixels, Why> {
    let o = opened(data).expect("a RAW file");
    develop_file(data, &o, DECODE_MAX, None).map(|(p, _)| p)
}

fn developed(data: &[u8]) -> Pixels {
    develop_bytes(data).unwrap_or_else(|e| panic!("not developed: {e}"))
}

/// The pixel in the middle of quadrant (`qx`, `qy`).
fn at(p: &Pixels, qx: usize, qy: usize) -> [u8; 3] {
    let Samples::U8(v) = &p.samples else {
        panic!("8-bit samples")
    };
    assert_eq!(p.channels, Channels::Rgb);
    let (w, h) = (p.width as usize, p.height as usize);
    let (x, y) = (w / 4 + qx * w / 2, h / 4 + qy * h / 2);
    let i = (y * w + x) * 3;
    [v[i], v[i + 1], v[i + 2]]
}

fn quadrant_pixels(p: &Pixels) -> [[u8; 3]; 4] {
    [at(p, 0, 0), at(p, 1, 0), at(p, 0, 1), at(p, 1, 1)]
}

/// The pixels are the sRGB form of `want` (linear), each channel within `tol`.
fn assert_scene(p: &Pixels, want: [[f64; 3]; 4], tol: f64) {
    for (got, w) in quadrant_pixels(p).iter().zip(want) {
        for c in 0..3 {
            let e = srgb8(w[c].clamp(0.0, 1.0));
            assert!(
                (f64::from(got[c]) - e).abs() <= tol,
                "{got:?} is not {:?} (channel {c}, wanted {e})",
                w
            );
        }
    }
}

/// `scene` through the standard curve, for a layout that states none: the
/// largest and smallest of a colour take it, the middle keeps its place.
fn toned(scene: [[f64; 3]; 4]) -> [[f64; 3]; 4] {
    let curve = super::tone::curve(&super::tone::STANDARD).expect("a curve");
    let f = |v: f64| f64::from(curve[(v * 65535.0 + 0.5) as usize]);
    scene.map(|c| {
        let c = c.map(|v| v.clamp(0.0, 1.0));
        let (lo, hi) = (c[0].min(c[1]).min(c[2]), c[0].max(c[1]).max(c[2]));
        c.map(|v| {
            if hi == lo {
                f(hi)
            } else {
                f(lo) + (f(hi) - f(lo)) * (v - lo) / (hi - lo)
            }
        })
    })
}

/// The generic matrix applied to the scene scaled channel by channel by `scale`
/// (what a white balance leaves of the sensor's colours).
fn generic_scene(scale: [f64; 3]) -> [[f64; 3]; 4] {
    QUADRANTS.map(|q| {
        let c = [0, 1, 2].map(|k| (q[k] * scale[k]).min(1.0));
        colour::GENERIC.map(|r| r[0] * c[0] + r[1] * c[1] + r[2] * c[2])
    })
}

/// A picture whose quadrant colours are those a red, a green, a blue and a white
/// scene have, whatever the balance and matrix.
fn assert_hues(p: &Pixels) {
    let [r, g, b, w] = quadrant_pixels(p);
    assert!(r[0] > r[1] + 60 && r[0] > r[2] + 60, "red quadrant {r:?}");
    assert!(g[1] > g[0] + 60 && g[1] > g[2] + 60, "green quadrant {g:?}");
    assert!(b[2] > b[0] + 60 && b[2] > b[1] + 60, "blue quadrant {b:?}");
    let spread = w.iter().max().unwrap() - w.iter().min().unwrap();
    assert!(spread < 40, "white quadrant {w:?}");
}

// Lossless JPEG.

/// A noisy gradient, `comps` samples a pixel, of `precision` bits.
fn pattern(w: usize, h: usize, comps: usize, precision: u32) -> Vec<u16> {
    let top = (1u32 << precision) - 1;
    (0..w * h * comps)
        .map(|i| {
            let (x, y, c) = (i / comps % w, i / comps / w, i % comps);
            let v = (x * 37 + y * 91 + c * 500 + (i * i) % 53) as u32;
            (v % (top + 1)) as u16
        })
        .collect()
}

#[test]
fn lossless_jpeg_decodes_every_predictor_and_the_point_transform() {
    for predictor in 1..=7 {
        for (comps, precision, point) in [(2, 14, 0), (1, 12, 0), (3, 16, 0), (2, 12, 2)] {
            let mut want = pattern(9, 7, comps, precision);
            for v in &mut want {
                *v &= !((1u16 << point) - 1);
            }
            let stream = build::ljpeg(9, 7, comps, precision, predictor, point, None, &want);
            let frame = ljpeg::decode(&stream, usize::MAX).unwrap_or_else(|e| {
                panic!("predictor {predictor}, {comps} components of {precision} bits: {e}")
            });
            assert_eq!(
                (frame.width, frame.height, frame.comps),
                (9, 7, comps),
                "size"
            );
            assert_eq!(
                frame.samples, want,
                "predictor {predictor}, {comps} components of {precision} bits, shift {point}"
            );
        }
    }
}

#[test]
fn lossless_jpeg_restarts_begin_the_prediction_again() {
    let want = pattern(6, 9, 2, 14);
    for rows in [1, 2, 4] {
        let stream = build::ljpeg(6, 9, 2, 14, 4, 0, Some(rows), &want);
        let frame = ljpeg::decode(&stream, usize::MAX).expect("decodes");
        assert_eq!(frame.samples, want, "restart every {rows} rows");
    }
}

#[test]
fn lossy_jpeg_that_is_cut_fails_with_a_reason() {
    let rgb: Vec<u8> = (0..16 * 8 * 3).map(|i| (i * 7) as u8).collect();
    let stream = build::jpeg(16, 8, &rgb);
    assert!(dng::lossy_tile(&stream, 16, 8, 16 * 8 * 3, None).is_ok());
    let mut padded = stream.clone();
    padded.extend([0, 0]);
    assert!(dng::lossy_tile(&padded, 16, 8, 16 * 8 * 3, None).is_ok());
    for cut in 0..stream.len() {
        let r = dng::lossy_tile(&stream[..cut], 16, 8, 16 * 8 * 3, None);
        assert!(r.is_err(), "cut at {cut} of {} decoded", stream.len());
    }
    // A byte flipped anywhere: a picture or a reason, never a panic.
    for i in 0..stream.len() {
        let mut d = stream.clone();
        d[i] ^= 0x5A;
        let _ = dng::lossy_tile(&d, 16, 8, 16 * 8 * 3, None);
    }
}

#[test]
fn lossless_jpeg_that_is_cut_or_damaged_fails_with_a_reason() {
    let want = pattern(16, 12, 2, 14);
    let stream = build::ljpeg(16, 12, 2, 14, 1, 0, None, &want);
    // The entropy data, which a cut must reach to matter.
    for cut in 0..stream.len() - 3 {
        let r = ljpeg::decode(&stream[..cut], usize::MAX);
        assert!(r.is_err(), "cut at {cut} of {} decoded", stream.len());
    }
    // A byte flipped anywhere: a result or a reason, never a panic.
    for i in 0..stream.len() {
        let mut d = stream.clone();
        d[i] ^= 0x5A;
        let _ = ljpeg::decode(&d, usize::MAX);
    }
}

#[test]
fn lossless_jpeg_larger_than_its_data_is_refused_before_it_is_allocated() {
    let mut stream = build::ljpeg(8, 8, 1, 12, 1, 0, None, &pattern(8, 8, 1, 12));
    // The frame header states 4000 by 4000.
    let sof = stream.windows(2).position(|w| w == [0xFF, 0xC3]).unwrap();
    stream[sof + 5..sof + 9].copy_from_slice(&[0x0F, 0xA0, 0x0F, 0xA0]);
    assert_eq!(
        ljpeg::decode(&stream, usize::MAX).err(),
        Some(Why::Damaged("lossless JPEG larger than its data"))
    );
    // And what the caller leaves room for is kept to.
    let honest = build::ljpeg(8, 8, 1, 12, 1, 0, None, &pattern(8, 8, 1, 12));
    assert_eq!(ljpeg::decode(&honest, 63).err(), Some(Why::TooLarge));
}

#[test]
fn lossless_jpeg_that_is_lossy_or_subsampled_is_not_read() {
    let mut stream = build::ljpeg(8, 8, 1, 12, 1, 0, None, &pattern(8, 8, 1, 12));
    let sof = stream.windows(2).position(|w| w == [0xFF, 0xC3]).unwrap();
    let mut subsampled = stream.clone();
    // The sampling factors of the first component: 2 by 1.
    subsampled[sof + 11] = 0x21;
    assert_eq!(
        ljpeg::decode(&subsampled, usize::MAX).err(),
        Some(Why::Unsupported("subsampled lossless JPEG"))
    );
    stream[sof + 1] = 0xC0;
    assert_eq!(
        ljpeg::decode(&stream, usize::MAX).err(),
        Some(Why::Unsupported("JPEG is not lossless"))
    );
}

// DNG.

fn dng_scene() -> Dng {
    Dng::new(40, 28)
}

#[test]
fn dng_is_developed_to_the_colours_of_the_scene() {
    // The forward matrix and the color matrix that make the camera sRGB.
    for (forward, color, neutral) in [
        (true, false, [1.0, 1.0, 1.0]),
        (false, true, [1.0, 1.0, 1.0]),
        (true, false, [0.5, 1.0, 0.7]),
    ] {
        let d = Dng {
            forward_matrix: forward,
            color_matrix: color,
            neutral,
            ..dng_scene()
        };
        let p = developed(&build::dng(&d));
        assert_eq!((p.width, p.height), (20, 14));
        assert_scene(&p, QUADRANTS, 3.0);
    }
}

#[test]
fn dng_white_balance_from_the_color_matrix_makes_grey_grey() {
    let d = Dng {
        forward_matrix: false,
        color_matrix: true,
        neutral: [0.5, 1.0, 0.7],
        ..dng_scene()
    };
    let [_, _, _, white] = quadrant_pixels(&developed(&build::dng(&d)));
    let spread = white.iter().max().unwrap() - white.iter().min().unwrap();
    assert!(spread <= 2, "white quadrant {white:?}");
}

#[test]
fn dng_lossless_jpeg_strips_and_tiles_equal_uncompressed_samples() {
    let plain = developed(&build::dng(&dng_scene()));
    for predictor in [1, 6] {
        let strips = Dng {
            lossless: Some(predictor),
            strip: 5,
            ..dng_scene()
        };
        assert_eq!(
            developed(&build::dng(&strips)),
            plain,
            "strips, predictor {predictor}"
        );
        // Tiles that do not divide the picture.
        let tiles = Dng {
            lossless: Some(predictor),
            tile: Some((16, 8)),
            ..dng_scene()
        };
        assert_eq!(
            developed(&build::dng(&tiles)),
            plain,
            "tiles, predictor {predictor}"
        );
    }
    // Uncompressed tiles and 16-bit samples too, in either byte order.
    let tiles = Dng {
        tile: Some((16, 8)),
        ..dng_scene()
    };
    assert_eq!(developed(&build::dng(&tiles)), plain, "uncompressed tiles");
    for le in [true, false] {
        let wide = Dng {
            bits: 16,
            black: 64.0 * 16.0,
            white: 65535.0,
            le,
            ..dng_scene()
        };
        assert_scene(&developed(&build::dng(&wide)), QUADRANTS, 3.0);
    }
}

/// DJI writes two rows of the sensor in one line of the JPEG.
#[test]
fn dng_lossless_jpeg_lines_need_not_be_the_tiles_rows() {
    let plain = developed(&build::dng(&dng_scene()));
    for (tile, strip) in [(None, 28), (None, 4), (Some((16, 8)), 28)] {
        let d = Dng {
            lossless: Some(1),
            tile,
            strip,
            rows_a_line: 2,
            ..dng_scene()
        };
        assert_eq!(developed(&build::dng(&d)), plain, "{tile:?} {strip}");
    }
}

#[test]
fn dng_of_linear_raw_is_developed_without_a_filter_array() {
    for lossless in [None, Some(1)] {
        let d = Dng {
            linear: true,
            lossless,
            ..dng_scene()
        };
        let p = developed(&build::dng(&d));
        assert_eq!((p.width, p.height), (20, 14));
        assert_scene(&p, QUADRANTS, 3.0);
    }
}

#[test]
fn lossy_dng_is_developed_from_its_jpeg_tiles_and_table() {
    // The 8-bit values are the square root of the linear ones.
    let table: Vec<u16> = (0..256u32)
        .map(|i| (i * i * 65535 / (255 * 255)) as u16)
        .collect();
    // Strips (the last of 4 rows) and tiles (the last column cut).
    for tile in [None, Some((16, 8))] {
        let d = Dng {
            linear: true,
            lossy: true,
            bits: 8,
            black: 0.0,
            white: 65535.0,
            table: Some(table.clone()),
            tile,
            strip: 8,
            ..dng_scene()
        };
        let p = developed(&build::dng(&d));
        assert_eq!((p.width, p.height), (20, 14));
        assert_scene(&p, QUADRANTS, 4.0);
    }
}

#[test]
fn dng_linearization_table_maps_the_stored_values() {
    let d = Dng {
        table: Some((0..4096u32).map(|i| (i * 2) as u16).collect()),
        black: 128.0,
        white: 8190.0,
        ..dng_scene()
    };
    assert_scene(&developed(&build::dng(&d)), QUADRANTS, 3.0);
}

#[test]
fn dng_lossy_and_jpeg_xl_are_not_developed() {
    for (compression, why) in [
        (34892, "lossy DNG"),
        (52546, "JPEG XL DNG"),
        (8, "DNG compression"),
    ] {
        let d = Dng {
            compression: Some(compression),
            ..dng_scene()
        };
        assert_eq!(
            develop_bytes(&build::dng(&d)).err(),
            Some(Why::Unsupported(why))
        );
    }
}

#[test]
fn dng_that_states_more_than_it_holds_is_refused_before_it_is_allocated() {
    // 8000 by 8000 is within the budget, so only the data it holds stops it.
    let d = Dng {
        claimed: Some((8000, 8000)),
        strip: 8000,
        ..dng_scene()
    };
    assert_eq!(
        develop_bytes(&build::dng(&d)).err(),
        Some(Why::Damaged("sensor data cut short"))
    );
    let d = Dng {
        claimed: Some((8000, 8000)),
        strip: 8000,
        lossless: Some(1),
        ..dng_scene()
    };
    assert!(develop_bytes(&build::dng(&d)).is_err());
}

#[test]
fn developing_is_bounded_by_the_budget() {
    let data = build::dng(&dng_scene());
    // 40 by 28 samples, and a picture of 20 by 14, take a few kilobytes.
    assert!(preview(&data, 1 << 20).is_ok());
    assert_eq!(preview(&data, 3000).err(), Some(Error::TooLarge));
    assert_eq!(preview(&data, 0).err(), Some(Error::TooLarge));
}

#[test]
fn a_small_preview_gives_way_to_the_developed_picture() {
    assert!(is_small(1023, 10) && is_small(10, 1023));
    assert!(!is_small(1024, 10) && !is_small(10, 1024));
    let d = Dng {
        preview: true,
        orientation: Some(6),
        ..dng_scene()
    };
    let (p, info) = preview(&build::dng(&d), DECODE_MAX).expect("a picture");
    assert!(info.developed);
    // The developed size, turned by the orientation.
    assert_eq!(
        (info.width, info.height, p.width, p.height),
        (20, 14, 14, 20)
    );
    // Where the sensor data is not read, the preview stays.
    let d = Dng {
        preview: true,
        compression: Some(34892),
        ..dng_scene()
    };
    let (p, info) = preview(&build::dng(&d), DECODE_MAX).expect("the preview");
    assert!(!info.developed);
    assert_eq!((p.width, p.height), (4, 3));
}

// The makers' layouts.

#[test]
fn mrw_is_developed_with_its_white_balance() {
    // The sensor sees red at half. Gains of 2, 1, 1 for red, green, blue, in the
    // order of the pattern (G B R G), give the scene back.
    let data = build::mrw(32, 24, [256, 256, 512, 256], [0.5, 1.0, 1.0]);
    let p = developed(&data);
    assert_eq!((p.width, p.height), (16, 12));
    assert_scene(&p, toned(generic_scene([1.0; 3])), 3.0);
    // Gains of 1 leave the red at half, which the file says.
    let data = build::mrw(32, 24, [256; 4], [0.5, 1.0, 1.0]);
    assert_scene(
        &developed(&data),
        toned(generic_scene([0.5, 1.0, 1.0])),
        3.0,
    );
}

#[test]
fn olympus_is_developed_with_its_black_level_valid_bits_and_balance() {
    // The sensor sees red at half. Red 2.0 and blue 1.0, in 256ths, give the
    // scene back; 1.0 and 1.0 leave the red at half.
    let data = build::orf(32, 24, 512, 256, [0.5, 1.0, 1.0]);
    let p = developed(&data);
    assert_eq!((p.width, p.height), (16, 12));
    assert_scene(&p, toned(generic_scene([1.0; 3])), 3.0);
    let data = build::orf(32, 24, 256, 256, [0.5, 1.0, 1.0]);
    assert_scene(
        &developed(&data),
        toned(generic_scene([0.5, 1.0, 1.0])),
        3.0,
    );
}

#[test]
fn olympus_sensor_is_not_shown_as_the_grey_picture_it_is_stored_as() {
    // The first directory is the sensor, as a grey picture of 1100 by 8: not a
    // thumbnail, and not the picture either.
    let data = build::orf(1100, 8, 256, 256, [1.0; 3]);
    let (p, info) = preview(&data, DECODE_MAX).expect("a picture");
    assert!(info.developed);
    assert_eq!((p.width, p.height, p.channels), (550, 4, Channels::Rgb));
}

#[test]
fn maker_notes_give_the_balance_black_level_and_valid_bits() {
    let data = build::orf(32, 24, 512, 384, [1.0; 3]);
    let o = opened(&data).unwrap();
    let scan = o.scan.as_ref().unwrap();
    let m = families::maker_note(&data, scan, scan.header.le).expect("an Olympus maker note");
    assert_eq!(
        (m.black, m.valid_bits, m.balance),
        (Some(32.0), Some(10), Some([2.0, 1.0, 1.5]))
    );
    let data = build::nef(32, 24, 2.0, 1.5);
    let o = opened(&data).unwrap();
    let scan = o.scan.as_ref().unwrap();
    let m = families::maker_note(&data, scan, scan.header.le).expect("a Nikon one");
    assert_eq!(
        (m.black, m.valid_bits, m.balance),
        (None, None, Some([2.0, 1.0, 1.5]))
    );
}

#[test]
fn nikon_uncompressed_samples_are_developed() {
    let p = developed(&build::nef(32, 24, 1.0, 1.0));
    assert_eq!((p.width, p.height), (16, 12));
    assert_hues(&p);
}

#[test]
fn canon_slices_put_the_columns_back() {
    // 64 columns in slices of 24, 24 and 16, and in one.
    let sliced = developed(&build::cr2(64, 32, 24, (64, 32)));
    let whole = developed(&build::cr2(64, 32, 64, (64, 32)));
    assert_eq!(sliced, whole);
    assert_eq!((sliced.width, sliced.height), (32, 16));
    assert_hues(&sliced);
}

#[test]
fn canon_picture_is_the_size_the_exif_directory_states() {
    let p = developed(&build::cr2(64, 32, 64, (56, 28)));
    // The margin (8 columns, 4 rows) is on the left and the top.
    assert_eq!((p.width, p.height), (28, 14));
}

#[test]
fn fuji_uncompressed_samples_are_developed() {
    let data = build::raf(48, 36);
    let p = developed(&data);
    assert_eq!((p.width, p.height), (24, 18));
    assert_hues(&p);
    // The samples are the ones that were packed.
    let m = families::mosaic(&data, Kind::Raf, None, DECODE_MAX).expect("a mosaic");
    let sent = build::mosaic(48, 36, &build::xtrans(), 6, 64.0, 4095.0, [1.0; 3]);
    assert_eq!(m.data, sent);
}

#[test]
fn files_of_the_families_that_are_cut_or_damaged_fail_with_a_reason() {
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("dng", build::dng(&dng_scene())),
        (
            "dng lossless tiles",
            build::dng(&Dng {
                lossless: Some(4),
                tile: Some((16, 8)),
                ..dng_scene()
            }),
        ),
        (
            "dng linear",
            build::dng(&Dng {
                linear: true,
                ..dng_scene()
            }),
        ),
        (
            "dng lossy tiles",
            build::dng(&Dng {
                linear: true,
                lossy: true,
                bits: 8,
                black: 0.0,
                white: 65535.0,
                table: Some((0..256u32).map(|i| (i * 257) as u16).collect()),
                tile: Some((16, 8)),
                ..dng_scene()
            }),
        ),
        ("mrw", build::mrw(32, 24, [256; 4], [1.0; 3])),
        ("raf", build::raf(48, 36)),
        ("cr2", build::cr2(64, 32, 24, (64, 32))),
        ("orf", build::orf(32, 24, 256, 256, [1.0; 3])),
        ("nef", build::nef(32, 24, 1.0, 1.0)),
    ];
    for (name, data) in &files {
        let o = opened(data).unwrap_or_else(|| panic!("{name} is not RAW"));
        assert!(develop_file(data, &o, DECODE_MAX, None).is_ok(), "{name}");
        // Cut: the sensor data is gone, or the structure that says where it is.
        for k in 1..24 {
            let cut = &data[..data.len() * k / 24];
            if let Some(o) = opened(cut) {
                let r = develop_file(cut, &o, DECODE_MAX, None);
                if k < 8 {
                    assert!(r.is_err(), "{name} cut at {k}/24 developed");
                }
            }
        }
        // A byte changed: a picture or a reason.
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..400 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let mut d = data.clone();
            let at = (seed >> 33) as usize % d.len();
            d[at] = (seed >> 20) as u8;
            if let Some(o) = opened(&d) {
                let _ = develop_file(&d, &o, 1 << 24, None);
            }
        }
    }
}

// What a DNG says of its development.

fn tags() -> build::Tiff {
    build::Tiff::new(true, 42)
}

/// An opcode list of `(id, flags, parameters)`.
fn list(ops: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = (ops.len() as u32).to_be_bytes().to_vec();
    for (id, flags, params) in ops {
        for v in [*id, 0x0103_0000, *flags, params.len() as u32] {
            out.extend(v.to_be_bytes());
        }
        out.extend(params);
    }
    out
}

fn longs(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn doubles(v: &[f64]) -> Vec<u8> {
    v.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn floats(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// An area of every plane: top, left, bottom, right, then the pitches.
fn area(rect: [u32; 4], pitch: [u32; 2]) -> Vec<u8> {
    let [t, l, b, r] = rect;
    longs(&[t, l, b, r, 0, 3, pitch[0], pitch[1]])
}

const ALL: [u32; 4] = [0, 0, 1000, 1000];

/// A map of `rows` by `cols` gains over the whole picture.
fn gain_map(rect: [u32; 4], pitch: [u32; 2], (rows, cols): (u32, u32), gains: &[f32]) -> Vec<u8> {
    let mut p = area(rect, pitch);
    p.extend(longs(&[rows, cols]));
    // Spacing and origin: the points at the two edges.
    p.extend(doubles(&[1.0, 1.0, 0.0, 0.0]));
    p.extend(longs(&[1]));
    p.extend(floats(gains));
    p
}

/// The scene's file with an opcode list in the tag `tag`, stating an exposure
/// of 0, so that nothing brightens what the opcodes darken.
fn with_list(tag: u16, ops: &[(u32, u32, Vec<u8>)]) -> Dng {
    Dng {
        first_extra: vec![tags().rational(50730, &[0.0])],
        sensor_extra: vec![tags().undefined(tag, &list(ops))],
        ..dng_scene()
    }
}

/// The red of the red quadrant, the green of the green one, ...: the scene's
/// bright channels, then a dim one of the first quadrant.
fn levels(p: &Pixels) -> [u8; 4] {
    let [r, g, b, _] = quadrant_pixels(p);
    [r[0], g[1], b[2], r[1]]
}

#[track_caller]
fn near(got: u8, linear: f64) {
    let want = srgb8(linear);
    assert!(
        (f64::from(got) - want).abs() <= 2.0,
        "{got} is not {want} (linear {linear})"
    );
}

#[test]
fn dng_stated_exposure_replaces_the_guessed_brightening() {
    // White is four times what the sensor reaches: the guess would brighten.
    let dim = Dng {
        white_tag: Some(64 + 4 * (4095 - 64)),
        ..dng_scene()
    };
    let guessed = levels(&developed(&build::dng(&dim)));
    assert!(guessed[0] > 200, "{guessed:?}");
    let stated = |ev: &[(u16, f64)]| Dng {
        first_extra: ev.iter().map(|&(t, v)| tags().rational(t, &[v])).collect(),
        ..dim.clone()
    };
    near(
        levels(&developed(&build::dng(&stated(&[(50730, 0.0)]))))[0],
        0.2,
    );
    near(
        levels(&developed(&build::dng(&stated(&[(50730, 1.0)]))))[0],
        0.4,
    );
    let both = stated(&[(50730, 2.0), (51109, -1.0)]);
    near(levels(&developed(&build::dng(&both)))[0], 0.4);
}

#[test]
fn dng_negative_exposure_keeps_clipped_highlights_white() {
    let d = Dng {
        first_extra: vec![tags().rational(50730, &[-1.0])],
        ..dng_scene()
    };
    let p = developed(&build::dng(&d));
    // The white quadrant stays white, and a dim value is halved.
    assert_eq!(quadrant_pixels(&p)[3], [255; 3]);
    near(levels(&p)[3], 0.1);
}

#[test]
fn dng_profile_tone_curve_is_applied() {
    let t = tags();
    // (0, 0), (0.2, 0.6), (1, 1).
    let points = [0.0f32, 0.0, 0.2, 0.6, 1.0, 1.0];
    let bytes: Vec<u8> = points.iter().flat_map(|v| v.to_le_bytes()).collect();
    let d = Dng {
        first_extra: vec![t.floats(50940, &bytes), t.rational(50730, &[0.0])],
        ..dng_scene()
    };
    let p = developed(&build::dng(&d));
    near(levels(&p)[3], 0.6);
    assert_eq!(quadrant_pixels(&p)[3], [255; 3]);
}

#[test]
fn a_file_with_no_tone_curve_takes_the_standard_one() {
    let d = Dng {
        standard_curve: true,
        first_extra: vec![tags().rational(50730, &[0.0])],
        ..dng_scene()
    };
    let p = developed(&build::dng(&d));
    // Linear 0.2 on the natural spline of `tone::STANDARD`, and white stays white.
    near(levels(&p)[3], 0.3326);
    assert_eq!(quadrant_pixels(&p)[3], [255; 3]);
}

#[test]
fn dng_gain_map_multiplies_the_samples_of_its_pitch() {
    // The red samples of an RGGB array, halved before the demosaic.
    let d = with_list(51009, &[(9, 0, gain_map(ALL, [2, 2], (1, 1), &[0.5]))]);
    let p = developed(&build::dng(&d));
    let [r, g, b, _] = levels(&p);
    near(r, 0.4);
    near(g, 0.8);
    near(b, 0.8);
}

#[test]
fn dng_gain_map_is_interpolated_between_its_points() {
    // 1 at the left edge, 0 at the right.
    let d = with_list(51022, &[(9, 0, gain_map(ALL, [1, 1], (1, 2), &[1.0, 0.0]))]);
    let p = developed(&build::dng(&d));
    let [r, g, _, _] = quadrant_pixels(&p);
    // The columns of the two readings, as fractions of the 40 wide sensor.
    near(r[0], 0.8 * (1.0 - 11.0 / 40.0));
    near(g[1], 0.8 * (1.0 - 31.0 / 40.0));
}

#[test]
fn dng_map_table_of_the_first_list_maps_stored_values() {
    // Halves what is over the black level of 64.
    let table: Vec<u8> = (0..4096u16)
        .flat_map(|v| (64 + v.saturating_sub(64) / 2).to_be_bytes())
        .collect();
    let mut params = area(ALL, [1, 1]);
    params.extend(longs(&[4096]));
    params.extend(table);
    let p = developed(&build::dng(&with_list(51008, &[(7, 0, params)])));
    near(levels(&p)[0], 0.4);
}

#[test]
fn dng_polynomial_delta_and_scale_opcodes_change_the_values() {
    let run = |id: u32, values: Vec<u8>, count: u32| {
        let mut params = area(ALL, [1, 1]);
        params.extend(longs(&[count]));
        params.extend(values);
        levels(&developed(&build::dng(&with_list(
            51022,
            &[(id, 0, params)],
        ))))
    };
    // 0.5 x.
    near(run(8, doubles(&[0.0, 0.5]), 1)[0], 0.4);
    // -0.1 for each row, or column.
    near(run(10, floats(&[-0.1; 40]), 40)[0], 0.7);
    near(run(11, floats(&[-0.1; 40]), 40)[0], 0.7);
    // Halved for each row, or column.
    near(run(12, floats(&[0.5; 40]), 40)[0], 0.4);
    near(run(13, floats(&[0.5; 40]), 40)[0], 0.4);
    // Only the rows from the middle on: the list's first value is theirs.
    let mut params = area([14, 0, 1000, 1000], [1, 1]);
    params.extend(longs(&[14]));
    params.extend(floats(&[0.5; 14]));
    let p = developed(&build::dng(&with_list(51022, &[(12, 0, params)])));
    near(quadrant_pixels(&p)[0][0], 0.8);
    near(quadrant_pixels(&p)[2][2], 0.4);
}

#[test]
fn dng_fix_vignette_radial_lifts_by_the_distance_from_the_centre() {
    let mut k = [0.0; 7];
    k[0] = -0.5;
    k[5] = 0.5;
    k[6] = 0.5;
    let p = developed(&build::dng(&with_list(51022, &[(3, 0, doubles(&k))])));
    // The reading of the red quadrant: column 10 of 20, row 7 of 14, whose
    // centre is at (10.5, 7.5) of the 40 by 28 sensor.
    let (cx, cy) = (19.5f64, 13.5f64);
    let r2 = ((10.5 - cx).powi(2) + (7.5 - cy).powi(2)) / (cx * cx + cy * cy);
    near(levels(&p)[0], 0.8 * (1.0 - 0.5 * r2));
}

#[test]
fn dng_warp_resamples_from_where_the_polynomial_says() {
    // Half the distance from the top left corner: the red quadrant everywhere.
    let rectilinear = [
        &longs(&[1])[..],
        &doubles(&[0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    ]
    .concat();
    // A fisheye's f is k atan(r) / r.
    let fisheye = [&longs(&[1])[..], &doubles(&[0.5, 0.0, 0.0, 0.0, 0.0, 0.0])].concat();
    for (id, params) in [(1, rectilinear), (2, fisheye)] {
        let p = developed(&build::dng(&with_list(51022, &[(id, 0, params)])));
        for got in quadrant_pixels(&p) {
            assert!(
                got[0] > 200 && got[1] < 140 && got[2] < 140,
                "{id}: {got:?}"
            );
        }
    }
}

#[test]
fn dng_bad_pixels_are_filled_from_their_colour() {
    let plain = developed(&build::dng(&dng_scene()));
    let hot = vec![(4, 4, 4095), (5, 4, 4095), (30, 20, 4095), (31, 21, 4095)];
    let dirty = Dng {
        hot: hot.clone(),
        ..dng_scene()
    };
    assert_ne!(developed(&build::dng(&dirty)), plain);
    // By value.
    let by_value = Dng {
        hot: hot.iter().map(|&(x, y, _)| (x, y, 7)).collect(),
        ..with_list(51008, &[(4, 0, longs(&[7, 0]))])
    };
    assert_eq!(developed(&build::dng(&by_value)), plain);
    // Listed: two points and a rectangle (row, column).
    let listed = Dng {
        hot,
        ..with_list(
            51008,
            &[(5, 0, longs(&[0, 2, 1, 4, 4, 4, 5, 20, 30, 22, 32]))],
        )
    };
    assert_eq!(developed(&build::dng(&listed)), plain);
}

#[test]
fn dng_trim_bounds_narrows_the_picture() {
    let d = with_list(51022, &[(6, 0, longs(&[0, 0, 20, 30]))]);
    let p = developed(&build::dng(&d));
    assert_eq!((p.width, p.height), (15, 10));
}

#[test]
fn dng_black_level_deltas_of_columns_and_rows_are_subtracted() {
    let t = tags();
    let d = Dng {
        sensor_extra: vec![
            t.rational(50715, &[240.0; 40]),
            t.rational(50716, &[400.0; 28]),
        ],
        // No brightening by guess.
        first_extra: vec![t.rational(50730, &[0.0])],
        ..dng_scene()
    };
    // The same samples with a black level of 64 + 240 + 400.
    let p = developed(&build::dng(&d));
    let dim = 64.0 + 0.2 * (4095.0 - 64.0);
    near(levels(&p)[3], (dim - 704.0) / (4095.0 - 704.0));
}

#[test]
fn dng_missed_mandatory_opcodes_are_told_and_optional_ones_are_not() {
    let flag = |flags: u32| {
        let d = with_list(51022, &[(200, flags, Vec::new())]);
        super::develop(&build::dng(&d), DECODE_MAX)
            .expect("developed")
            .1
            .uncorrected
    };
    assert!(flag(0));
    assert!(!flag(1));
}

#[test]
fn dng_hostile_opcode_lists_end_in_a_picture_that_says_so() {
    let huge = u32::MAX;
    let mut nan_map = gain_map(ALL, [1, 1], (1, 1), &[f32::NAN]);
    let mut far_area = gain_map([huge, huge, huge, huge], [huge, huge], (1, 1), &[2.0]);
    let zero_pitch = gain_map(ALL, [0, 0], (1, 1), &[2.0]);
    let huge_map = gain_map(ALL, [1, 1], (huge, huge), &[2.0]);
    let inf_warp = [
        &longs(&[1])[..],
        &doubles(&[f64::INFINITY, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    ]
    .concat();
    let wild_warp = [
        &longs(&[1])[..],
        &doubles(&[1e308, 1e308, -1e308, 0.0, 1e308, 0.0, 1e300, -1e300]),
    ]
    .concat();
    let vignette = doubles(&[1e308, -1e308, 0.0, 0.0, 0.0, 9e9, -9e9]);
    let bad_rects = longs(&[0, 0, 100, 0, 0, huge, huge]);
    let cases: Vec<(u32, Vec<u8>, bool)> = vec![
        (9, std::mem::take(&mut nan_map), true),
        (9, std::mem::take(&mut far_area), false),
        (9, zero_pitch, true),
        (9, huge_map, true),
        (1, inf_warp, true),
        (1, longs(&[huge]), true),
        (1, wild_warp, false),
        (3, vignette, false),
        (5, longs(&[0, huge, huge]), true),
        (5, bad_rects, true),
        (7, [area(ALL, [1, 1]), longs(&[huge])].concat(), true),
        (10, [area(ALL, [1, 1]), longs(&[huge])].concat(), true),
    ];
    for tag in [51008, 51009, 51022] {
        for (i, (id, params, missed)) in cases.iter().enumerate() {
            let d = with_list(tag, &[(*id, 0, params.clone())]);
            let (_, info) = super::develop(&build::dng(&d), DECODE_MAX)
                .unwrap_or_else(|e| panic!("case {i} in {tag}: {e}"));
            // A bad pixel opcode is for a mosaic: missed after the demosaic.
            if *missed {
                assert!(info.uncorrected, "case {i} in {tag}");
            }
        }
    }
    // A count of opcodes past the data, and a list cut anywhere.
    let whole = list(&[(3, 0, doubles(&[0.1; 7])), (9, 0, nan_map)]);
    let mut cuts: Vec<Vec<u8>> = (0..whole.len()).map(|n| whole[..n].to_vec()).collect();
    cuts.push(huge.to_be_bytes().to_vec());
    for bytes in cuts {
        let d = Dng {
            sensor_extra: vec![tags().undefined(51022, &bytes)],
            ..dng_scene()
        };
        assert!(develop_bytes(&build::dng(&d)).is_ok());
    }
}

#[test]
fn dng_opcode_work_is_bounded_by_the_size_of_the_picture() {
    // Each of these walks the whole picture.
    let k = doubles(&[0.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.5]);
    let ops = vec![(3, 0, k); 40];
    let d = with_list(51022, &ops);
    let (_, info) = super::develop(&build::dng(&d), DECODE_MAX).expect("developed");
    assert!(info.uncorrected);
    let few = with_list(51022, &ops[..8]);
    let (_, info) = super::develop(&build::dng(&few), DECODE_MAX).expect("developed");
    assert!(!info.uncorrected);
}

#[test]
fn crafted_black_level_dimensions_and_slice_counts_do_not_panic() {
    // rows * cols * samples overflows usize.
    let d = Dng {
        linear: true,
        black_dim: Some([u32::MAX, u32::MAX]),
        ..dng_scene()
    };
    assert!(develop_bytes(&build::dng(&d)).is_ok());
    // A slice count of 1e30 saturates to usize::MAX.
    let data = build::cr2_slices(64, 32, 24, (64, 32), Some([1e30, 24.0, 16.0]));
    assert!(matches!(develop_bytes(&data), Err(Why::Damaged("slices"))));
}
