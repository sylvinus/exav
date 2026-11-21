//! Developing sensor data: the lossless JPEG decoder, DNG, and the makers'
//! own layouts, on files written by `build` from the specifications.

use super::build::{self, Dng, QUADRANTS, srgb8};
use super::*;

fn develop_bytes(data: &[u8]) -> Result<Pixels, Why> {
    let o = opened(data).expect("a RAW file");
    develop_file(data, &o, DECODE_MAX)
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
    assert!(dng::lossy_tile(&stream, 16, 8, 16 * 8 * 3).is_ok());
    let mut padded = stream.clone();
    padded.extend([0, 0]);
    assert!(dng::lossy_tile(&padded, 16, 8, 16 * 8 * 3).is_ok());
    for cut in 0..stream.len() {
        let r = dng::lossy_tile(&stream[..cut], 16, 8, 16 * 8 * 3);
        assert!(r.is_err(), "cut at {cut} of {} decoded", stream.len());
    }
    // A byte flipped anywhere: a picture or a reason, never a panic.
    for i in 0..stream.len() {
        let mut d = stream.clone();
        d[i] ^= 0x5A;
        let _ = dng::lossy_tile(&d, 16, 8, 16 * 8 * 3);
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
    assert_scene(&p, generic_scene([1.0; 3]), 3.0);
    // Gains of 1 leave the red at half, which the file says.
    let data = build::mrw(32, 24, [256; 4], [0.5, 1.0, 1.0]);
    assert_scene(&developed(&data), generic_scene([0.5, 1.0, 1.0]), 3.0);
}

#[test]
fn olympus_is_developed_with_its_black_level_valid_bits_and_balance() {
    // The sensor sees red at half. Red 2.0 and blue 1.0, in 256ths, give the
    // scene back; 1.0 and 1.0 leave the red at half.
    let data = build::orf(32, 24, 512, 256, [0.5, 1.0, 1.0]);
    let p = developed(&data);
    assert_eq!((p.width, p.height), (16, 12));
    assert_scene(&p, generic_scene([1.0; 3]), 3.0);
    let data = build::orf(32, 24, 256, 256, [0.5, 1.0, 1.0]);
    assert_scene(&developed(&data), generic_scene([0.5, 1.0, 1.0]), 3.0);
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
        assert!(develop_file(data, &o, DECODE_MAX).is_ok(), "{name}");
        // Cut: the sensor data is gone, or the structure that says where it is.
        for k in 1..24 {
            let cut = &data[..data.len() * k / 24];
            if let Some(o) = opened(cut) {
                let r = develop_file(cut, &o, DECODE_MAX);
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
                let _ = develop_file(&d, &o, 1 << 24);
            }
        }
    }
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
