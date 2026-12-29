use super::*;
use image::ImageFormat;

fn solid_png(w: u32, h: u32, rgb: [u8; 3]) -> Vec<u8> {
    let img = image::RgbImage::from_pixel(w, h, image::Rgb(rgb));
    let mut out = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(img)
        .write_to(&mut out, ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

fn clamav(data: &[u8]) -> Result<String, Error> {
    Hasher::new(Preset::ClamAv)
        .hash(data)
        .map(|h| h.to_string())
}

#[test]
fn solid_nonblack_is_dc_only() {
    // A flat non-black field: only the DC coefficient is positive, the median
    // is 0, so only the first bit is set.
    for color in [
        [255, 255, 255],
        [128, 128, 128],
        [200, 30, 30],
        [10, 10, 200],
    ] {
        let png = solid_png(64, 64, color);
        for preset in [Preset::ClamAv, Preset::ImagehashPhash] {
            let h = Hasher::new(preset).hash(&png).unwrap();
            assert_eq!(h.to_string(), "8000000000000000", "{preset:?} {color:?}");
        }
    }
}

#[test]
fn solid_black_is_all_zero() {
    assert_eq!(
        clamav(&solid_png(64, 64, [0, 0, 0])).unwrap(),
        "0000000000000000"
    );
}

/// `sigtool --fuzzy-img` from ClamAV 1.5.4 prints `fed581d5812a853b` for
/// this JPEG; image 0.24's decoder gave `fed581d5812b852b`.
#[test]
fn a_jpeg_hashes_as_clamav_decodes_it() {
    let jpeg = include_bytes!("../tests/fixtures/decoder_sensitive.jpg");
    assert_eq!(clamav(jpeg).unwrap(), "fed581d5812a853b");
}

/// A JPEG whose hash is another one with libjpeg's rounding, which pictures
/// are shown with: `9a1625232d1f2f2f`. This is what `sigtool --fuzzy-img` from
/// ClamAV 1.4.6 prints.
#[test]
fn a_jpeg_keeps_the_rounding_of_the_databases_hashes() {
    let jpeg = include_bytes!("../tests/fixtures/rounding_sensitive.jpg");
    assert_eq!(clamav(jpeg).unwrap(), "9a1625332d1e2f2f");
}

/// A JPEG that ends after the first of its three scans hashes as
/// `sigtool --fuzzy-img` from ClamAV 1.4.6 prints: the missing components
/// count as 0, where the picture is shown with them neutral.
#[test]
fn a_jpeg_with_missing_scans_hashes_as_clamav_decodes_it() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../exav-render/tests/fixtures/images/sequential-non-interleaved.jpg"
    );
    let mut jpeg = std::fs::read(path).unwrap();
    // The Huffman table of the second scan follows the first.
    let scan = jpeg.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
    let next = jpeg[scan..].windows(2).position(|w| w == [0xff, 0xc4]);
    jpeg.truncate(scan + next.unwrap());
    jpeg.extend([0xff, 0xd9]);
    assert_eq!(clamav(&jpeg).unwrap(), "800e7f593377364c");
}

/// The second of three scans names Huffman tables that are not in the file.
#[test]
fn a_jpeg_whose_scan_has_no_tables_is_not_hashed() {
    let mut jpeg = render_fixture("images/sequential-non-interleaved.jpg");
    assert!(clamav(&jpeg).is_ok());
    // Both of its selectors are 1; only the second scan is of component 2.
    let header = [0xff, 0xda, 0, 8, 1, 2, 0x11];
    let second = jpeg.windows(7).position(|w| w == header).unwrap();
    jpeg[second + 6] = 0x22;
    assert_eq!(clamav(&jpeg), Err(Error::Undecodable));
}

/// A picture of exav-render's fixtures (`images/make.py` there).
fn render_fixture(name: &str) -> Vec<u8> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../exav-render/tests/fixtures");
    std::fs::read(format!("{dir}/{name}")).unwrap()
}

/// The hash of a JPEG with the bytes from `at` replaced by `with`, and cut after
/// them if not `rest`. The values expected below are what `sigtool --fuzzy-img`
/// from ClamAV 1.4.6 prints. Each file is shown otherwise than it is hashed.
fn damaged(name: &str, at: usize, with: &[u8], rest: bool) -> String {
    let mut jpeg = render_fixture(name);
    let after = jpeg.split_off(at);
    jpeg.extend(with);
    if rest {
        jpeg.extend(&after[with.len()..]);
    }
    clamav(&jpeg).unwrap()
}

const BASELINE: &str = "images/luma-2x2-interleaved.jpg";
const PROGRESSIVE: &str = "images/luma-2x2-progressive.jpg";

/// The rest of the picture is grey.
#[test]
fn a_jpeg_with_a_bad_code_hashes_as_clamav_decodes_it() {
    assert_eq!(damaged(BASELINE, 668, &[0xfe], true), "8c0c0c8efeff3131");
}

/// A code of its table gives the refinement a size of 2, where only 0 and 1 are
/// allowed. That scan and the ones after it are left out.
#[test]
fn a_jpeg_with_a_bad_refinement_code_hashes_as_clamav_decodes_it() {
    assert_eq!(damaged(PROGRESSIVE, 627, &[0x02], true), "821c3b7c2b37546e");
}

/// The row that runs out of data is decoded from zeros.
#[test]
fn a_cut_jpeg_hashes_as_clamav_decodes_it() {
    assert_eq!(damaged(BASELINE, 1051, &[], false), "80395f3c6b16764e");
}

/// The blocks after the marker are decoded from zeros.
#[test]
fn a_jpeg_with_an_early_end_marker_hashes_as_clamav_decodes_it() {
    let end = [0xff, 0xd9];
    assert_eq!(damaged(BASELINE, 1000, &end, false), "800b7f386b76167c");
}

/// A comment, whose length is of the data, ends the picture.
#[test]
fn a_jpeg_with_a_segment_inside_its_scan_hashes_as_clamav_decodes_it() {
    let comment = [0xff, 0xfe];
    assert_eq!(damaged(BASELINE, 1000, &comment, true), "800b7fb82b77964c");
}

/// A marker the decoder does not know is passed over.
#[test]
fn a_jpeg_with_an_unknown_marker_in_its_scan_hashes_as_clamav_decodes_it() {
    let app5 = [0xff, 0xe5];
    assert_eq!(damaged(BASELINE, 1000, &app5, true), "800b7fb06977966c");
}

#[test]
fn a_jpeg_without_one_of_its_restart_markers_hashes_as_clamav_decodes_it() {
    let mut jpeg = render_fixture("images/luma-2x2-restart.jpg");
    assert_eq!(jpeg[1019], 0xff);
    jpeg.drain(1019..1021);
    assert_eq!(clamav(&jpeg).unwrap(), "a11e731e633f1664");
}

/// Later scans are decoded from zeros, and what is missing is not smoothed.
#[test]
fn a_cut_progressive_jpeg_hashes_as_clamav_decodes_it() {
    assert_eq!(damaged(PROGRESSIVE, 506, &[], false), "821c3b7cab775446");
}

/// `sigtool --fuzzy-img` refuses the pictures of the tests below, or its decoder
/// panics. The hash is that of the picture as it is shown.
#[test]
fn an_arithmetic_coded_jpeg_hashes_as_the_same_picture_huffman_coded() {
    let huffman = clamav(&render_fixture(BASELINE)).unwrap();
    assert_eq!(huffman, "821c3b7c2977546e");
    for name in ["arithmetic", "arithmetic-progressive"] {
        let jpeg = render_fixture(&format!("images/{name}.jpg"));
        assert_eq!(clamav(&jpeg).unwrap(), huffman, "{name}");
    }
}

/// The width of the first component is not that of the picture, which made the
/// fingerprint decoder garble it.
#[test]
fn a_jpeg_with_luma_sampled_below_chroma_is_hashed_as_shown() {
    for (name, hash) in [
        (
            "fuzz/jpeg-sampling-factors-that-do-not-nest.jpg",
            "c134cfba1fdaa114",
        ),
        ("images/luma-below-chroma.jpg", "821c3b7c2b775466"),
    ] {
        assert_eq!(clamav(&render_fixture(name)).unwrap(), hash, "{name}");
    }
}

#[test]
fn a_gif_with_an_unknown_extension_is_hashed_as_shown() {
    let mut gif = include_bytes!("../tests/fixtures/img/rgb.gif").to_vec();
    let whole = clamav(&gif).unwrap();
    // Before the image, after the palette.
    let at = 13 + (6 << (gif[10] & 7));
    gif.splice(at..at, *b"\x21\x2a\x03abc\x00");
    assert_eq!(clamav(&gif).unwrap(), whole);
}

#[test]
fn a_tiff_with_a_wrong_checksum_is_hashed_as_shown() {
    let mut tiff = include_bytes!("../tests/fixtures/img/deflate.tif").to_vec();
    let whole = clamav(&tiff).unwrap();
    // The last byte of the only strip, which starts at 8.
    tiff[8 + 17_295 - 1] ^= 1;
    assert_eq!(clamav(&tiff).unwrap(), whole);
}

/// Decoding a file cut before its first block gives one colour, which is no
/// picture to hash.
#[test]
fn a_failed_decode_of_one_colour_is_not_hashed() {
    let mut jpeg = render_fixture("images/arithmetic.jpg");
    let scan = jpeg.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
    jpeg.truncate(scan + 14);
    assert_eq!(clamav(&jpeg), Err(Error::Undecodable));
}

/// `sigtool --fuzzy-img` reads neither JPEG 2000 nor JBIG2, but the hash is
/// one of pixels: these files hash as the PNGs they were losslessly encoded
/// from do (exav-render's fixtures, see make.py there). The hashes are what
/// sigtool (ClamAV 1.4.3) prints for those PNGs. They are not among
/// clamscan's graphics.
#[test]
#[cfg(all(feature = "jp2", feature = "jbig2"))]
fn jpeg_2000_and_jbig2_hash_as_the_same_pixels_in_a_png() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../exav-render/tests/fixtures/images"
    );
    let read = |name: &str| std::fs::read(format!("{dir}/{name}")).unwrap();
    for (file, f, png, sigtool) in [
        ("rgb.jp2", Format::Jpeg2000, "rgb.png", "f0a50fd80dda4b1e"),
        ("rgb.j2k", Format::Jpeg2000, "rgb.png", "f0a50fd80dda4b1e"),
        (
            "generic.jb2",
            Format::Jbig2,
            "bilevel.png",
            "d656ab50a9e9c82d",
        ),
        (
            "generic-random.jb2",
            Format::Jbig2,
            "bilevel.png",
            "d656ab50a9e9c82d",
        ),
    ] {
        let data = read(file);
        assert_eq!(Format::detect(&data), Some(f), "{file}");
        assert_eq!(clamav(&read(png)).unwrap(), sigtool, "{png}");
        assert_eq!(clamav(&data).unwrap(), sigtool, "{file}");
        assert!(
            Formats::ALL.contains(f) && Formats::NONE.with(f).contains(f),
            "{file}"
        );
        assert!(!Formats::CLAMAV_GRAPHICS.contains(f), "{file}");
        let graphics = Hasher::with_params(Params {
            formats: Formats::CLAMAV_GRAPHICS,
            ..Params::CLAMAV
        })
        .unwrap();
        assert_eq!(
            graphics.hash(&data).map(|h| h.to_string()),
            Err(Error::Unsupported),
            "{file}"
        );
    }
}

#[test]
fn a_non_image_is_unsupported() {
    assert_eq!(
        clamav(b"not an image at all, just text bytes"),
        Err(Error::Unsupported)
    );
    assert_eq!(
        clamav(b"\x89PNG\r\n\x1a\n truncated"),
        Err(Error::Undecodable)
    );
}

/// `sigtool --fuzzy-img` hashes a WebP; clamscan, scanning, does not take
/// one for graphics.
#[cfg(feature = "webp")]
#[test]
fn a_webp_is_hashed_but_not_clamav_graphics() {
    let img = image::RgbImage::from_pixel(16, 16, image::Rgb([90, 160, 20]));
    let mut out = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(img)
        .write_to(&mut out, ImageFormat::WebP)
        .unwrap();
    let webp = out.into_inner();
    assert_eq!(Format::detect(&webp), Some(Format::Webp));
    assert_eq!(clamav(&webp).unwrap(), "8000000000000000");
    let scan = Hasher::with_params(Params {
        formats: Formats::CLAMAV_GRAPHICS,
        ..Params::CLAMAV
    })
    .unwrap();
    assert_eq!(scan.hash(&webp), Err(Error::Unsupported));
}

/// A gradient with every channel varying, `h` rows tall so that its
/// conversion takes several strips.
fn gradient(w: u32, h: u32) -> DynamicImage {
    DynamicImage::ImageRgba16(image::ImageBuffer::from_fn(w, h, |x, y| {
        image::Rgba([
            (x * 1031 + y * 7) as u16,
            ((y * 523) ^ (x * 97)) as u16,
            (x * y * 13) as u16,
            (65535 - y * 11) as u16,
        ])
    }))
}

/// [`gray_bt601`] by converting the whole image to RGB8 at once.
fn gray_whole(img: &DynamicImage) -> GrayImage {
    let rgb = img.to_rgb8();
    let mut gray = GrayImage::new(rgb.width(), rgb.height());
    for (src, dst) in rgb.pixels().zip(gray.pixels_mut()) {
        dst.0[0] = luma_bt601(src[0], src[1], src[2]);
    }
    gray
}

/// Every pixel type turns grey strip by strip as it does whole, in any
/// colour space, and an RGB8 image in place as through a copy.
#[test]
fn grey_is_the_same_strip_by_strip() {
    let src = gradient(1024, 3000);
    let mut p3 = src.clone();
    p3.set_color_space(image::metadata::Cicp::DISPLAY_P3)
        .unwrap();
    for img in [
        src.clone(),
        p3,
        DynamicImage::ImageRgb8(src.to_rgb8()),
        DynamicImage::ImageRgba8(src.to_rgba8()),
        DynamicImage::ImageLuma8(src.to_luma8()),
        DynamicImage::ImageLumaA8(src.to_luma_alpha8()),
        DynamicImage::ImageRgb16(src.to_rgb16()),
        DynamicImage::ImageLuma16(src.to_luma16()),
        DynamicImage::ImageLumaA16(src.to_luma_alpha16()),
        DynamicImage::ImageRgb32F(src.to_rgb32f()),
        DynamicImage::ImageRgba32F(src.to_rgba32f()),
    ] {
        let what = format!("{:?} {:?}", img.color(), img.color_space());
        let row = 1024 * usize::from(img.color().bytes_per_pixel());
        assert!(STRIP_BYTES / row < 3000, "{what}: fits one strip");
        assert!(gray_bt601(img.clone()) == gray_whole(&img), "{what}");
    }
}

/// Decoding past the caller's allowance is a limit, not an undecodable file.
#[test]
fn an_image_past_the_allowance_is_too_large() {
    let png = solid_png(64, 64, [9, 99, 199]);
    let at = |max| {
        Hasher::with_params(Params {
            max_decode_bytes: max,
            ..Params::CLAMAV
        })
        .unwrap()
        .hash(&png)
    };
    assert_eq!(at(64 * 64), Err(Error::TooLarge));
    // The pixels, their grey copy and the resize all fit.
    assert!(at(64 * 64 * 3 + 64 * 64 + 64 * 32 * 4 + 1024).is_ok());
}

/// The headers of a JPEG up to its first scan: `samples` is the sampling
/// factors of each component (`0x22` for 2 by 2), `scan` the components of
/// the first scan.
fn jpeg_headers(progressive: bool, w: u16, h: u16, samples: &[u8], scan: u8) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xFE, 0, 4, b'h', b'i'];
    v.extend([0xFF, if progressive { 0xC2 } else { 0xC0 }]);
    v.extend((8 + 3 * samples.len() as u16).to_be_bytes());
    v.push(8);
    v.extend(h.to_be_bytes());
    v.extend(w.to_be_bytes());
    v.push(samples.len() as u8);
    for (id, hv) in samples.iter().enumerate() {
        v.extend([id as u8 + 1, *hv, 0]);
    }
    v.extend([0xFF, 0xDA]);
    v.extend((6 + 2 * u16::from(scan)).to_be_bytes());
    v.push(scan);
    for id in 0..scan {
        v.extend([id + 1, 0]);
    }
    v.extend([0, 63, 0]);
    v
}

/// What the headers of a JPEG say it holds beside its pixels.
#[test]
fn a_jpeg_is_charged_for_its_coefficients() {
    let yuv420 = [0x22, 0x11, 0x11];
    let holds = |data: &[u8]| jpeg_holds(data);
    let pixels = 4000 * 3000 * 3;
    // 250 by 188 MCUs of 6 blocks of 64 samples, two bytes each.
    assert_eq!(
        holds(&jpeg_headers(true, 4000, 3000, &yuv420, 3)),
        Some((pixels, 2 * 250 * 188 * 6 * 64))
    );
    // Baseline with every component in the first scan holds none.
    assert_eq!(
        holds(&jpeg_headers(false, 4000, 3000, &yuv420, 3)),
        Some((pixels, 0))
    );
    // One component to a scan holds them, with no subsampling to spare.
    assert_eq!(
        holds(&jpeg_headers(false, 4000, 3000, &[0x11; 3], 1)),
        Some((pixels, 2 * 3 * 500 * 375 * 64))
    );
    // Grey: one byte a pixel.
    assert_eq!(
        holds(&jpeg_headers(true, 100, 50, &[0x11], 1)),
        Some((5000, 2 * 13 * 7 * 64))
    );
    assert_eq!(holds(&jpeg_headers(true, 100, 50, &[0x11], 1)[..20]), None);
    assert_eq!(holds(b"\xFF\xD8\xFF\xD9"), None);
    assert_eq!(holds(b"\xFF\xD8"), None);
}

/// A stray standalone marker between the frame and the scan ends the walk of
/// the headers, but the decoder reads on: the coefficients are charged as for
/// a progressive file.
#[test]
fn a_stray_marker_before_the_scan_is_charged_as_progressive() {
    for marker in [0x01, 0xD3] {
        let mut data = jpeg_headers(false, 4000, 3000, &[0x22, 0x11, 0x11], 3);
        let sos = data.windows(2).position(|w| w == [0xFF, 0xDA]).unwrap();
        data.splice(sos..sos, [0xFF, marker]);
        assert_eq!(
            jpeg_holds(&data),
            Some((4000 * 3000 * 3, 2 * 250 * 188 * 6 * 64)),
            "{marker:#x}"
        );
    }
    // No frame before it: nothing to charge.
    let mut data = jpeg_headers(false, 4000, 3000, &[0x22, 0x11, 0x11], 3);
    data.splice(2..2, [0xFF, 0x01]);
    assert_eq!(jpeg_holds(&data), None);
}

/// A progressive JPEG whose coefficients and pixels do not fit is refused
/// from its headers, as a limit, where the decoder (which counts the pixels
/// only) would take them: the headers alone reach the decoder only when the
/// budget covers both.
#[test]
fn a_progressive_jpeg_past_the_allowance_is_too_large() {
    let data = jpeg_headers(true, 4000, 3000, &[0x22, 0x11, 0x11], 3);
    let at = |max| {
        Hasher::with_params(Params {
            max_decode_bytes: max,
            ..Params::CLAMAV
        })
        .unwrap()
        .hash(&data)
    };
    let both = 36_000_000 + 36_096_000;
    assert_eq!(at(both - 1), Err(Error::TooLarge));
    assert_eq!(at(both), Err(Error::Undecodable));
    // Baseline holds only the pixels.
    let baseline = jpeg_headers(false, 4000, 3000, &[0x22, 0x11, 0x11], 3);
    let hasher = Hasher::with_params(Params {
        max_decode_bytes: 36_000_000,
        ..Params::CLAMAV
    })
    .unwrap();
    assert_eq!(hasher.hash(&baseline), Err(Error::Undecodable));
}

/// Layouts greyed in place are charged no copy, the others one.
#[test]
fn a_grey_copy_is_charged_to_the_layouts_that_make_one() {
    let src = gradient(64, 64);
    for (img, bt601, pillow) in [
        (DynamicImage::ImageLuma8(src.to_luma8()), false, false),
        (DynamicImage::ImageLumaA8(src.to_luma_alpha8()), false, true),
        (DynamicImage::ImageRgb8(src.to_rgb8()), false, false),
        (DynamicImage::ImageRgba8(src.to_rgba8()), false, true),
        (DynamicImage::ImageLuma16(src.to_luma16()), true, true),
        (
            DynamicImage::ImageLumaA16(src.to_luma_alpha16()),
            true,
            true,
        ),
        (DynamicImage::ImageRgb16(src.to_rgb16()), true, true),
        (DynamicImage::ImageRgba16(src.to_rgba16()), true, true),
        (DynamicImage::ImageRgb32F(src.to_rgb32f()), true, true),
        (DynamicImage::ImageRgba32F(src.to_rgba32f()), true, true),
    ] {
        for (grey, copies) in [(Grey::Bt601Float, bt601), (Grey::Pillow, pillow)] {
            let extra = grey_copy_bytes(&img, grey);
            assert_eq!(extra > 0, copies, "{:?} {grey:?}", img.color());
            assert!(extra == 0 || extra >= 64 * 64, "{:?} {grey:?}", img.color());
        }
    }
}

fn with_budget(resize: Resize, max_decode_bytes: u64) -> Hasher {
    let base = match resize {
        Resize::Pillow(_) => Params::IMAGEHASH_PHASH,
        _ => Params::CLAMAV,
    };
    Hasher::with_params(Params {
        resize,
        max_decode_bytes,
        ..base
    })
    .unwrap()
}

/// The resize of a very wide image is counted in the budget, with the grey
/// pixels it starts from, for every resize the hash can take: the hash is
/// refused one byte below the charge and is the same as without a budget at
/// it.
#[test]
fn a_wide_image_is_charged_for_its_resize() {
    const W: u32 = 100_000;
    let gray: Vec<u8> = (0..W).map(|x| (x * 7 % 251) as u8).collect();
    for (how, at_least) in [
        // `tmp`: 32 rows of `f32` per column.
        (Resize::Lanczos3, 32 * 4 * u64::from(W)),
        // The `image` crate's: 32 rows of four `f32` per column.
        (Resize::CatmullRom, 32 * 16 * u64::from(W)),
        (Resize::Gaussian, 32 * 16 * u64::from(W)),
        (Resize::Triangle, 32 * 16 * u64::from(W)),
        (Resize::Nearest, 32 * 16 * u64::from(W)),
        // The weights of one output pixel: 12 bytes for each of the 6 W / 32
        // source pixels (W / 32 for a box) it takes.
        (Resize::Pillow(PillowFilter::Lanczos), 2 * u64::from(W)),
        (Resize::Pillow(PillowFilter::Box), u64::from(W) / 4),
    ] {
        let charge = u64::from(W) + resize_bytes(W, 1, 32, how);
        assert!(charge >= at_least, "{how:?}: {charge}");
        let want = with_budget(how, u64::MAX).hash_gray(W, 1, &gray).unwrap();
        assert_eq!(
            with_budget(how, charge - 1).hash_gray(W, 1, &gray),
            Err(Error::TooLarge),
            "{how:?}"
        );
        assert_eq!(
            with_budget(how, charge).hash_gray(W, 1, &gray),
            Ok(want),
            "{how:?}"
        );
    }
}

/// The same through an encoded file: the decode fits the budget, the resize
/// does not.
#[test]
fn a_wide_png_is_too_large_to_resize() {
    const W: u32 = 100_000;
    let img = image::GrayImage::from_fn(W, 1, |x, _| image::Luma([(x * 7 % 251) as u8]));
    let mut png = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageLuma8(img)
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    let png = png.into_inner();
    let square = {
        let img = image::GrayImage::from_fn(316, 316, |x, y| image::Luma([(x * 7 + y) as u8]));
        let mut out = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageLuma8(img)
            .write_to(&mut out, ImageFormat::Png)
            .unwrap();
        out.into_inner()
    };
    for how in [Resize::Lanczos3, Resize::Pillow(PillowFilter::Lanczos)] {
        let free = with_budget(how, u64::MAX).hash(&png);
        assert!(free.is_ok(), "{how:?}");
        // 200 kB decodes it (a square of as many pixels hashes within it);
        // the resize takes more.
        assert!(with_budget(how, 200_000).hash(&square).is_ok(), "{how:?}");
        assert_eq!(
            with_budget(how, 200_000).hash(&png),
            Err(Error::TooLarge),
            "{how:?}"
        );
        assert_eq!(with_budget(how, 64 << 20).hash(&png), free, "{how:?}");
    }
}

/// Pillow's weights for a very tall image, which it resizes in two passes.
#[test]
fn a_tall_image_is_charged_for_pillow_weights() {
    const H: u32 = 2_000_000;
    let gray: Vec<u8> = (0..H).map(|y| (y * 7 % 251) as u8).collect();
    let how = Resize::Pillow(PillowFilter::Lanczos);
    let charge = u64::from(H) + resize_bytes(1, H, 32, how);
    // 12 bytes for each of 2 × ceil(3 × H / 32) + 1 source pixels.
    assert!(charge >= u64::from(H) * 9 / 4, "{charge}");
    let want = with_budget(how, u64::MAX).hash_gray(1, H, &gray).unwrap();
    assert_eq!(
        with_budget(how, charge - 1).hash_gray(1, H, &gray),
        Err(Error::TooLarge)
    );
    assert_eq!(with_budget(how, charge).hash_gray(1, H, &gray), Ok(want));
}

/// An image past what ClamAV decodes has no hash there either, so it is
/// not reported as a limit.
#[test]
fn an_image_past_what_clamav_decodes_is_undecodable() {
    let chunk = |kind: &[u8], body: &[u8]| {
        let mut c = (body.len() as u32).to_be_bytes().to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(body);
        let crc = crc32fast::hash(&c[4..]);
        c.extend_from_slice(&crc.to_be_bytes());
        c
    };
    let mut ihdr = 40_000u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&40_000u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend(chunk(b"IHDR", &ihdr));
    png.extend(chunk(b"IDAT", b"\x78\x9c"));
    png.extend(chunk(b"IEND", b""));
    assert_eq!(clamav(&png), Err(Error::Undecodable));
    let small = Hasher::with_params(Params {
        max_decode_bytes: 1 << 20,
        ..Params::CLAMAV
    })
    .unwrap();
    assert_eq!(small.hash(&png), Err(Error::TooLarge));
}

/// The pixel entry points hash as decoding the same pixels does.
#[test]
fn pixels_hash_as_the_file_does() {
    let img = gradient(97, 61).to_rgb8();
    let mut png = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(img.clone())
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    for preset in [Preset::ClamAv, Preset::ImagehashPhash] {
        let h = Hasher::new(preset);
        let file = h.hash(png.get_ref()).unwrap();
        assert_eq!(
            h.hash_rgb8(97, 61, img.as_raw()).unwrap(),
            file,
            "{preset:?}"
        );
        let rgba = DynamicImage::ImageRgb8(img.clone()).to_rgba8();
        assert_eq!(
            h.hash_rgba8(97, 61, rgba.as_raw()).unwrap(),
            file,
            "{preset:?}"
        );
    }
    assert!(
        Hasher::new(Preset::ClamAv)
            .hash_rgb8(97, 61, &[0; 5])
            .is_err()
    );
}

/// Dimensions are the caller's: ones whose pixel count does not fit a `usize`
/// are a mismatch with the buffer, not an overflow.
#[test]
fn dimensions_whose_pixel_count_overflows_are_refused() {
    let h = Hasher::new(Preset::ClamAv);
    assert!(h.hash_rgb8(u32::MAX, u32::MAX, &[0; 12]).is_err());
    assert!(h.hash_rgba8(u32::MAX, u32::MAX, &[0; 12]).is_err());
}

#[test]
fn sizes_and_hex() {
    let png = {
        let img = gradient(200, 150).to_rgb8();
        let mut c = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img)
            .write_to(&mut c, ImageFormat::Png)
            .unwrap();
        c.into_inner()
    };
    for (size, digits) in [(5, 7), (8, 16), (16, 64)] {
        let p = Params {
            hash_size: size,
            ..Params::IMAGEHASH_PHASH
        };
        let h = Hasher::with_params(p).unwrap().hash(&png).unwrap();
        assert_eq!(h.bits().len(), (size * size) as usize);
        let s = h.to_string();
        assert_eq!(s.len(), digits, "{size}");
        // Back from hex, with the leading padding bits.
        let back: ImageHash = s.parse().unwrap();
        assert_eq!(back.bits()[back.bits().len() - h.bits().len()..], *h.bits());
    }
    let a: ImageHash = "ff00".parse().unwrap();
    let b: ImageHash = "0f01".parse().unwrap();
    assert_eq!(a.distance(&b), Some(5));
    assert_eq!(a.distance(&"ff".parse().unwrap()), None);
    assert_eq!(a.to_bytes(), vec![0xff, 0]);
}

#[test]
fn bad_params_are_refused() {
    for p in [
        Params {
            hash_size: 1,
            ..Params::CLAMAV
        },
        Params {
            highfreq_factor: 0,
            ..Params::CLAMAV
        },
        Params {
            hash_size: 4096,
            ..Params::CLAMAV
        },
        Params {
            keep_dc: false,
            highfreq_factor: 1,
            ..Params::CLAMAV
        },
    ] {
        assert!(
            matches!(Hasher::with_params(p), Err(Error::InvalidParams(_))),
            "{p:?}"
        );
    }
    assert!(
        Hasher::with_params(Params {
            keep_dc: false,
            ..Params::CLAMAV
        })
        .is_ok()
    );
}

/// A small fixed-seed generator (xorshift64*), so that the tests below run on
/// the same pixels everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u32) -> u32 {
        (self.next() >> 33) as u32 % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 56) as u8).collect()
    }
}

/// How an image's pixels are filled.
#[derive(Clone, Copy, Debug)]
enum Fill {
    Random,
    Flat(u8),
    /// Black and white, in bands of random width, rows and columns.
    Edges,
}

fn fill(rng: &mut Rng, w: u32, h: u32, how: Fill) -> Vec<u8> {
    let n = w as usize * h as usize;
    match how {
        Fill::Random => rng.bytes(n),
        Fill::Flat(v) => vec![v; n],
        Fill::Edges => {
            let band = |rng: &mut Rng, len: u32| {
                let mut v = Vec::new();
                let mut on = rng.below(2) == 0;
                while v.len() < len as usize {
                    let run = 1 + rng.below(1 + len / 4);
                    v.extend(std::iter::repeat_n(on, run as usize));
                    on = !on;
                }
                v
            };
            let cols = band(rng, w);
            let rows = band(rng, h);
            (0..h as usize)
                .flat_map(|y| {
                    let rows = &rows;
                    cols.iter().map(move |&c| if c ^ rows[y] { 255 } else { 0 })
                })
                .collect()
        }
    }
}

/// The `image` crate's resize, as `resize` called it before `lanczos.rs`.
fn crate_resize(raw: &[u8], w: u32, h: u32, side: u32) -> Vec<u8> {
    DynamicImage::ImageLuma8(GrayImage::from_raw(w, h, raw.to_vec()).unwrap())
        .resize_exact(side, side, FilterType::Lanczos3)
        .into_luma8()
        .into_raw()
}

fn check_resize(rng: &mut Rng, w: u32, h: u32, side: u32, how: Fill) {
    let raw = fill(rng, w, h, how);
    let ours = resize(
        GrayImage::from_raw(w, h, raw.clone()).unwrap(),
        side,
        Resize::Lanczos3,
    );
    assert!(
        ours == crate_resize(&raw, w, h, side),
        "{w}x{h} to {side}, {how:?}"
    );
}

/// The Lanczos3 resize gives the `image` crate's bytes, over sizes from 1 by 1
/// up, larger and smaller than the output, thin and wide, the output size
/// itself, and several contents.
#[test]
fn lanczos3_resize_is_the_crates() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let fills = [Fill::Random, Fill::Flat(0), Fill::Flat(255), Fill::Edges];
    let marks = [1, 2, 3, 5, 31, 32, 33, 40, 64, 100, 257];
    for &w in &marks {
        for &h in &marks {
            for how in fills {
                check_resize(&mut rng, w, h, 32, how);
            }
        }
    }
    // Other output sizes: the hash size and factor are parameters.
    for side in [1, 2, 7, 16, 64, 100] {
        for (w, h) in [(1, 1), (3, 200), (200, 3), (150, 90), (side, side + 1)] {
            for how in fills {
                check_resize(&mut rng, w, h, side, how);
            }
        }
    }
    // Random sizes.
    for _ in 0..150 {
        let (w, h) = (1 + rng.below(300), 1 + rng.below(300));
        let how = fills[rng.below(4) as usize];
        check_resize(&mut rng, w, h, 32, how);
    }
    // One dimension already the output's, the other not.
    for (w, h) in [(32, 90), (90, 32), (32, 5), (5, 32)] {
        check_resize(&mut rng, w, h, 32, Fill::Random);
    }
    // Thin and wide, and a few in the thousands.
    for (w, h) in [
        (2000, 37),
        (37, 2000),
        (1, 900),
        (900, 1),
        (4000, 1),
        (1, 4000),
        (2400, 1800),
        (1800, 2400),
        (3000, 3000),
    ] {
        check_resize(&mut rng, w, h, 32, Fill::Random);
    }
    check_resize(&mut rng, 3000, 2000, 32, Fill::Edges);
}

/// A resize to the output's own size is left to the crate, which copies.
#[test]
fn lanczos3_resize_of_the_output_size_is_the_image() {
    let mut rng = Rng(7);
    let raw = rng.bytes(32 * 32);
    let g = GrayImage::from_raw(32, 32, raw.clone()).unwrap();
    assert_eq!(resize(g, 32, Resize::Lanczos3), raw);
}

/// Each 8-bit layout turns grey as the strip path does, which converts to RGB8
/// with the `image` crate first.
#[test]
fn grey_of_each_8_bit_layout_is_the_strip_path() {
    let mut rng = Rng(42);
    for (w, h) in [(1, 1), (3, 5), (64, 64), (4096, 1), (4097, 3), (101, 211)] {
        let n = w as usize * h as usize;
        for img in [
            DynamicImage::ImageLuma8(ImageBuffer::from_raw(w, h, rng.bytes(n)).unwrap()),
            DynamicImage::ImageLumaA8(ImageBuffer::from_raw(w, h, rng.bytes(2 * n)).unwrap()),
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, rng.bytes(3 * n)).unwrap()),
            DynamicImage::ImageRgba8(ImageBuffer::from_raw(w, h, rng.bytes(4 * n)).unwrap()),
        ] {
            let what = format!("{w}x{h} {:?}", img.color());
            let ours = gray_bt601(img.clone());
            assert_eq!(ours.dimensions(), (w, h), "{what}");
            assert!(ours == gray_whole(&img), "{what}");
        }
    }
}

/// Every RGB8 colour turns grey as `luma_bt601` gives it. 2^24 pixels.
#[test]
fn grey_of_every_rgb8_colour() {
    let mut raw = Vec::with_capacity(3 << 24);
    for c in 0..1u32 << 24 {
        raw.extend_from_slice(&[(c >> 16) as u8, (c >> 8) as u8, c as u8]);
    }
    let want: Vec<u8> = raw
        .as_chunks::<3>()
        .0
        .iter()
        .map(|p| luma_bt601(p[0], p[1], p[2]))
        .collect();
    let img = DynamicImage::ImageRgb8(ImageBuffer::from_raw(4096, 4096, raw).unwrap());
    assert!(gray_bt601(img).into_raw() == want);
}
