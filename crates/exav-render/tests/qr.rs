//! `qr`: the payloads of the QR codes in an image, in any format the image
//! decoders read, within the limits asked for. The codes are drawn here by an
//! encoder of their own (`qrcode`).

use exav_render::qr::{Found, Limits, Settings, find, find_in_grey};
use exav_unpack::Raster;
use image::{DynamicImage, GrayImage, ImageFormat, Rgba, RgbaImage};

/// [`exav_render::qr::wants`] for an object with no name, held as `head`.
fn wants(head: &[u8], raster: Option<&Raster>) -> bool {
    exav_render::qr::wants("", &head, raster)
}

/// [`exav_render::qr::search`] for an object with no name, with the default
/// extraction limits.
fn search(data: &[u8], raster: Option<&Raster>, settings: &Settings) -> Option<Found> {
    exav_render::qr::search("", data, raster, settings, &exav_unpack::Limits::default())
}

/// The modules of a code for `payload`, `scale` pixels each, with the quiet
/// zone of four modules around it; dark is `true`.
fn modules(payload: &str, scale: u32) -> (u32, Vec<bool>) {
    let code = qrcode::QrCode::new(payload.as_bytes()).unwrap();
    let n = code.width() as u32;
    let side = (n + 8) * scale;
    let colors = code.to_colors();
    let mut dark = vec![false; (side * side) as usize];
    for y in 0..side {
        for x in 0..side {
            let (mx, my) = (x / scale, y / scale);
            if (4..n + 4).contains(&mx) && (4..n + 4).contains(&my) {
                let c = colors[((my - 4) * n + (mx - 4)) as usize];
                dark[(y * side + x) as usize] = c == qrcode::Color::Dark;
            }
        }
    }
    (side, dark)
}

fn grey(payload: &str) -> GrayImage {
    let (side, dark) = modules(payload, 4);
    GrayImage::from_fn(side, side, |x, y| {
        image::Luma([if dark[(y * side + x) as usize] {
            0
        } else {
            255
        }])
    })
}

fn encoded(img: DynamicImage, format: ImageFormat) -> Vec<u8> {
    // The GIF and BMP encoders take colour.
    let img = match format {
        ImageFormat::Gif => DynamicImage::ImageRgba8(img.to_rgba8()),
        ImageFormat::Bmp => DynamicImage::ImageRgb8(img.to_rgb8()),
        _ => img,
    };
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, format).unwrap();
    out.into_inner()
}

fn read(data: &[u8]) -> Found {
    find(data, 1 << 28, &Limits::default()).unwrap()
}

const URL: &str = "https://login.evil.example/session?id=42";

#[test]
fn a_codes_payload_is_read_in_every_format_drawn() {
    for format in [ImageFormat::Png, ImageFormat::Gif, ImageFormat::Bmp] {
        let data = encoded(DynamicImage::ImageLuma8(grey(URL)), format);
        let f = read(&data);
        assert_eq!(f.payloads, [URL], "{format:?}");
        assert_eq!(f.cut, None, "{format:?}");
    }
}

#[test]
fn a_code_drawn_on_a_transparent_background_is_read() {
    let (side, dark) = modules(URL, 4);
    let img = RgbaImage::from_fn(side, side, |x, y| {
        if dark[(y * side + x) as usize] {
            Rgba([0, 0, 0, 255])
        } else {
            Rgba([0, 0, 0, 0])
        }
    });
    let f = read(&encoded(DynamicImage::ImageRgba8(img), ImageFormat::Png));
    assert_eq!(f.payloads, [URL]);
}

/// A code drawn light on a dark ground, which the first reading does not
/// find: the picture is read once more with its grey levels inverted.
#[test]
fn a_code_drawn_light_on_a_dark_ground_is_read() {
    let mut img = grey(URL);
    for pixel in img.pixels_mut() {
        pixel.0[0] = 255 - pixel.0[0];
    }
    let f = read(&encoded(DynamicImage::ImageLuma8(img), ImageFormat::Png));
    assert_eq!(f.payloads, [URL]);
    assert_eq!(f.cut, None);
}

#[test]
fn each_code_of_an_image_is_read_up_to_the_limit() {
    let a = grey("https://a.example/");
    let b = grey("https://b.example/");
    let mut both = GrayImage::from_pixel(
        a.width() + b.width(),
        a.height().max(b.height()),
        image::Luma([255]),
    );
    image::imageops::overlay(&mut both, &a, 0, 0);
    image::imageops::overlay(&mut both, &b, i64::from(a.width()), 0);
    let png = encoded(DynamicImage::ImageLuma8(both), ImageFormat::Png);
    let mut f = read(&png);
    f.payloads.sort();
    assert_eq!(f.payloads, ["https://a.example/", "https://b.example/"]);
    let one = Limits {
        max_codes: Some(1),
        ..Limits::default()
    };
    let f = find(&png, 1 << 28, &one).unwrap();
    assert_eq!(f.payloads.len(), 1);
    assert!(f.cut.unwrap().contains("more than 1"));
    // `None` reads them all.
    let all = Limits {
        max_codes: None,
        ..Limits::default()
    };
    let f = find(&png, 1 << 28, &all).unwrap();
    assert_eq!(f.payloads.len(), 2);
    assert_eq!(f.cut, None);
}

/// A grey image tiled with finder patterns (the square a code has in three
/// corners), `scale` pixels to a module, one every `pitch` pixels. Nothing in
/// it is a code, but every pair of patterns is a candidate group for the
/// reader.
fn tiled_finders(x: usize, y: usize, scale: usize, pitch: usize) -> u8 {
    let (mx, my) = ((x % pitch) / scale, (y % pitch) / scale);
    let dark = mx < 7
        && my < 7
        && (matches!(mx, 0 | 6)
            || matches!(my, 0 | 6)
            || ((2..=4).contains(&mx) && (2..=4).contains(&my)));
    if dark { 0 } else { 255 }
}

#[test]
fn a_search_that_runs_past_its_time_is_stopped_whatever_the_reader_is_doing() {
    // Thousands of finder patterns: the reader copies the whole image for each
    // pair it tries, which would take hours.
    let (side, scale, pitch) = (2000, 2, 24);
    let limits = Limits {
        max_time: Some(std::time::Duration::from_millis(100)),
        max_finders: None,
        max_grids: None,
        ..Limits::default()
    };
    let start = std::time::Instant::now();
    let f = find_in_grey(
        side,
        side,
        |x, y| tiled_finders(x, y, scale, pitch),
        1 << 30,
        &limits,
    );
    assert!(f.payloads.is_empty());
    assert!(f.cut.unwrap().contains("took over 100 ms"));
    // Far from the hours it takes unbounded; a loaded machine has room.
    assert!(start.elapsed() < std::time::Duration::from_secs(30));
}

/// An image with no code is searched twice, and the time limit is one for
/// both. The source of the grey levels is read once, for both, and no further
/// than the deadline lets the first reading go.
#[test]
fn the_time_limit_is_one_for_both_readings() {
    let (side, scale, pitch) = (2000, 2, 24);
    let limits = Limits {
        max_time: Some(std::time::Duration::from_millis(100)),
        max_finders: None,
        max_grids: None,
        ..Limits::default()
    };
    let read = std::cell::Cell::new(0usize);
    let f = find_in_grey(
        side,
        side,
        |x, y| {
            read.set(read.get() + 1);
            tiled_finders(x, y, scale, pitch)
        },
        1 << 30,
        &limits,
    );
    assert!(f.cut.unwrap().contains("took over 100 ms"));
    assert!(read.get() <= side * side, "{}", read.get());
}

/// The grey levels of an image are read from its source once, though an image
/// with no code is searched twice, the second time inverted: the source, and
/// the pixels it holds, are not needed after that read.
#[test]
fn an_image_with_no_code_has_its_source_read_once() {
    let (width, height) = (300, 200);
    let read = std::cell::Cell::new(0usize);
    let f = find_in_grey(
        width,
        height,
        |_, _| {
            read.set(read.get() + 1);
            255
        },
        1 << 24,
        &Limits::default(),
    );
    assert_eq!(f, Found::default());
    assert_eq!(read.get(), width * height);
}

#[test]
fn an_image_over_the_pixel_limit_is_not_searched() {
    let png = encoded(DynamicImage::ImageLuma8(grey(URL)), ImageFormat::Png);
    let small = Limits {
        max_pixels: Some(100),
        ..Limits::default()
    };
    let f = find(&png, 1 << 28, &small).unwrap();
    assert!(f.payloads.is_empty());
    assert!(f.cut.is_some());
    // `None` is no limit.
    let any = Limits {
        max_pixels: None,
        max_time: None,
        ..Limits::default()
    };
    assert_eq!(find(&png, 1 << 28, &any).unwrap().payloads, [URL]);
}

#[test]
fn an_image_without_a_code_and_what_is_not_an_image() {
    let blank = GrayImage::from_pixel(64, 64, image::Luma([255]));
    assert_eq!(
        read(&encoded(DynamicImage::ImageLuma8(blank), ImageFormat::Png)),
        Found::default()
    );
    assert!(find(b"not an image", 1 << 28, &Limits::default()).is_err());
}

/// The viewer shows what a truncated JPEG 2000 or JBIG2 file holds, but the
/// scan does not take that for the whole image: the search says the image does
/// not decode.
#[cfg(all(feature = "jp2", feature = "jbig2"))]
#[test]
fn a_truncated_jpeg_2000_or_jbig2_file_is_reported_unread() {
    let open = Settings {
        max_pixels: None,
        max_millis: None,
        max_codes: None,
        max_finders: None,
        max_grids: None,
        max_frames: None,
        max_draw_ops: None,
        max_pages: None,
        max_grid_cells: None,
        max_buffer_bytes: u64::MAX,
    };
    for name in ["rgb.jp2", "rgb.j2k", "generic.jb2"] {
        let path = format!(
            "{}/tests/fixtures/images/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let data = std::fs::read(&path).unwrap();
        assert!(exav_render::image::decode_any(&data[..data.len() / 2], 1 << 28).is_ok());
        let whole = search(&data, None, &open).unwrap();
        assert_eq!(whole.unread, None, "{name}");
        let half = search(&data[..data.len() / 2], None, &open).unwrap();
        assert!(half.unread.is_some(), "{name} cut in half");
    }
}

#[test]
fn a_search_under_a_callers_settings_says_why_it_was_cut() {
    let png = encoded(DynamicImage::ImageLuma8(grey(URL)), ImageFormat::Png);
    let open = Settings {
        max_pixels: None,
        max_millis: None,
        max_codes: None,
        max_finders: None,
        max_grids: None,
        max_frames: None,
        max_draw_ops: None,
        max_pages: None,
        max_grid_cells: None,
        max_buffer_bytes: u64::MAX,
    };
    assert_eq!(search(&png, None, &open).unwrap().payloads, [URL]);
    assert_eq!(search(b"not an image", None, &open), None);
    // An image that does not decode within the buffer limit has no payloads
    // and a reason, not an error.
    let tight = Settings {
        max_buffer_bytes: 64,
        ..open
    };
    let f = search(&png, None, &tight).unwrap();
    assert!(f.payloads.is_empty());
    assert!(f.cut.unwrap().contains("64-byte decode limit"));
    // The time limit given in milliseconds reaches the search.
    let blank = GrayImage::from_pixel(256, 256, image::Luma([255]));
    let blank = encoded(DynamicImage::ImageLuma8(blank), ImageFormat::Png);
    let late = Settings {
        max_millis: Some(0),
        ..open
    };
    assert!(
        search(&blank, None, &late)
            .unwrap()
            .cut
            .unwrap()
            .contains("took over 0 ms")
    );
}

/// A CCITT image is refused on the size its dictionary declares, before the
/// codec runs over its stream or anything is allocated for it.
#[test]
fn a_codec_image_over_the_pixel_limit_is_refused_before_it_is_decoded() {
    use exav_unpack::RasterCodec;
    let raster = Raster {
        width: 60_000,
        height: 60_000,
        bits: 1,
        codec: Some(RasterCodec::Ccitt {
            k: -1,
            end_of_line: false,
            encoded_byte_align: false,
            black_is_1: false,
            columns: 60_000,
            rows: 0,
        }),
        ..Raster::default()
    };
    let settings = Settings {
        max_pixels: Some(50_000_000),
        max_millis: None,
        max_codes: None,
        max_finders: None,
        max_grids: None,
        max_frames: None,
        max_draw_ops: None,
        max_pages: None,
        max_grid_cells: None,
        max_buffer_bytes: 1 << 40,
    };
    let f = search(&[0xff; 8], Some(&raster), &settings).unwrap();
    assert!(f.payloads.is_empty() && f.unread.is_none());
    assert!(f.cut.unwrap().contains("50000000-pixel limit"));
    // Without the pixel limit it is the buffer limit that refuses it, before
    // anything is allocated (the bitmap and the grey pixels need over 4 GB).
    let open = Settings {
        max_pixels: None,
        max_buffer_bytes: 1 << 30,
        ..settings
    };
    let f = search(&[0xff; 8], Some(&raster), &open).unwrap();
    assert!(f.payloads.is_empty() && f.unread.is_none());
    assert!(f.cut.unwrap().contains("1073741824-byte decode limit"));
}

fn unlimited() -> Settings {
    Settings {
        max_pixels: None,
        max_millis: None,
        max_codes: None,
        max_finders: None,
        max_grids: None,
        max_frames: None,
        max_draw_ops: None,
        max_pages: None,
        max_grid_cells: None,
        max_buffer_bytes: u64::MAX,
    }
}

/// What a caller does with a file: ask [`wants`] of its first 64 bytes, then
/// search it. The decoder alone must read it too, so that a failure is the
/// gate's.
fn gated_read(name: &str, file: &[u8]) {
    assert_eq!(read(file).payloads, [URL], "{name}: the decoder");
    assert!(wants(&file[..file.len().min(64)], None), "{name}: the gate");
    let f = search(file, None, &unlimited()).unwrap_or_else(|| panic!("{name}: not searched"));
    assert_eq!(f.payloads, [URL], "{name}");
    assert_eq!((f.cut, f.unread), (None, None), "{name}");
}

/// A grey JPEG of the code: one module to a block of 8 by 8 pixels, so that
/// each block is one level and only its DC coefficient is coded.
fn qr_jpeg(payload: &str) -> Vec<u8> {
    fn put(bits: &mut Vec<bool>, value: i32, len: u32) {
        bits.extend((0..len).rev().map(|i| value >> i & 1 == 1));
    }
    fn segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
        out.extend([0xFF, marker]);
        out.extend((body.len() as u16 + 2).to_be_bytes());
        out.extend(body);
    }
    let (blocks, dark) = modules(payload, 1);
    let side = (blocks * 8) as u16;
    let mut bits = Vec::new();
    let mut previous = 0;
    for dark in dark {
        // The DC coefficient of a block of 0 or 255 with a quantizer of 1.
        let level = if dark { -1024 } else { 1016 };
        let diff: i32 = level - previous;
        previous = level;
        // Codes of the DC table below: sizes 0, 10 and 11.
        let size = 32 - diff.unsigned_abs().leading_zeros();
        match size {
            0 => put(&mut bits, 0b0, 1),
            10 => put(&mut bits, 0b10, 2),
            11 => put(&mut bits, 0b110, 3),
            _ => unreachable!(),
        }
        if size > 0 {
            let extra = diff + if diff > 0 { 0 } else { (1 << size) - 1 };
            put(&mut bits, extra, size);
        }
        // The AC table's only symbol, the end of the block.
        put(&mut bits, 0b0, 1);
    }
    let mut entropy = Vec::new();
    for chunk in bits.chunks(8) {
        let byte = (0..8).fold(0u8, |b, i| {
            b << 1 | u8::from(chunk.get(i).is_none_or(|&bit| bit))
        });
        entropy.push(byte);
        if byte == 0xFF {
            entropy.push(0);
        }
    }
    let mut out = vec![0xFF, 0xD8];
    segment(&mut out, 0xDB, &[&[0][..], &[1; 64]].concat());
    let [h1, h0] = side.to_be_bytes();
    segment(&mut out, 0xC0, &[8, h1, h0, h1, h0, 1, 1, 0x11, 0]);
    let mut dc = vec![0x00, 1, 1, 1];
    dc.extend([0; 13]);
    dc.extend([0, 10, 11]);
    segment(&mut out, 0xC4, &dc);
    let mut ac = vec![0x10, 1];
    ac.extend([0; 15]);
    ac.push(0);
    segment(&mut out, 0xC4, &ac);
    segment(&mut out, 0xDA, &[1, 1, 0x00, 0, 63, 0]);
    out.extend(entropy);
    out.extend([0xFF, 0xD9]);
    out
}

/// A camera RAW file is not read as one image through its largest preview:
/// its pictures are its members (exav-unpack's walk of the file), each read
/// as the picture it is, so [`wants`] refuses the file. The families have a
/// signature of their own (or, for ORF and RW2, a TIFF header with another
/// magic number), then the JPEG preview with the code.
#[test]
fn a_raw_file_whose_preview_holds_a_code_is_read_as_a_member() {
    let jpeg = qr_jpeg(URL);
    let heads: [(&str, &[u8]); 7] = [
        ("raf", b"FUJIFILMCCD-RAW 0201"),
        ("x3f", b"FOVb\x02\0\x03\0"),
        ("mrw", b"\0MRM\0\0\0\0"),
        ("cr3", b"\0\0\0\x18ftypcrx \0\0\0\x01crx isom"),
        ("crw", b"II\x1A\0\0\0HEAPCCDR"),
        ("orf", b"IIRO\x08\0\0\0\0\0\0\0\0\0\0\0"),
        ("rw2", b"II\x55\0\x08\0\0\0\0\0\0\0\0\0\0\0"),
    ];
    let files: Vec<(&str, Vec<u8>)> = heads
        .iter()
        .map(|&(name, head)| {
            let mut file = head.to_vec();
            file.resize(64, 0);
            file.extend_from_slice(&jpeg);
            (name, file)
        })
        .collect();
    for (name, file) in &files {
        assert!(!wants(&file[..64], None), "{name}: the gate");
        assert_eq!(search(file, None, &unlimited()), None, "{name}");
        // The preview is a member of the file, which is read.
        let format = exav_unpack::detect(file).expect(name);
        let mut budget = exav_unpack::Budget::new(exav_unpack::Limits::default());
        let mut members = Vec::new();
        exav_unpack::walk(format, file, &mut budget, &mut |_, content, _| {
            if let Some(exav_unpack::Member::Stream(r)) = content {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(r, &mut bytes).unwrap();
                members.push(bytes);
            }
            None::<()>
        })
        .unwrap();
        assert_eq!(members, std::slice::from_ref(&jpeg), "{name}");
        gated_read(name, &members[0]);
    }
}

/// A camera file that is a TIFF structure is not read as the TIFF it also is,
/// nor through its largest preview: its previews are its members, and a file
/// that is only a TIFF by the name of a maker is read as a TIFF.
#[test]
fn a_tiff_based_camera_file_is_read_through_its_members() {
    let jpeg = qr_jpeg(URL);
    let jpeg_at = 8 + 2 + 3 * 12 + 4;
    let mut dng = b"II*\0\x08\0\0\0".to_vec();
    dng.extend(3u16.to_le_bytes());
    for (tag, kind, count, value) in [
        (0x201u16, 4u16, 1u32, jpeg_at as u32),
        (0x202, 4, 1, jpeg.len() as u32),
        (0xC612, 1, 4, 0x0000_0401),
    ] {
        dng.extend(tag.to_le_bytes());
        dng.extend(kind.to_le_bytes());
        dng.extend(count.to_le_bytes());
        dng.extend(value.to_le_bytes());
    }
    dng.extend(0u32.to_le_bytes());
    dng.extend(&jpeg);
    assert!(wants(&dng[..64], None));
    assert_eq!(search(&dng, None, &unlimited()), None);
    // The preview, as the member it is, is read.
    gated_read("the preview of a DNG", &jpeg);
}

/// A BigTIFF file with one uncompressed grey strip.
#[test]
fn a_bigtiff_file_holding_a_code_is_read() {
    let img = grey(URL);
    let (w, h) = img.dimensions();
    let entries: [(u16, u16, u64); 9] = [
        (256, 4, w.into()),
        (257, 4, h.into()),
        (258, 3, 8),
        (259, 3, 1),
        (262, 3, 1),
        (273, 4, 16 + 8 + 9 * 20 + 8),
        (277, 3, 1),
        (278, 4, h.into()),
        (279, 4, (w * h).into()),
    ];
    let mut file = b"II+\0\x08\0\0\0".to_vec();
    file.extend(16u64.to_le_bytes());
    file.extend((entries.len() as u64).to_le_bytes());
    for (tag, kind, value) in entries {
        file.extend(tag.to_le_bytes());
        file.extend(kind.to_le_bytes());
        file.extend(1u64.to_le_bytes());
        file.extend(value.to_le_bytes());
    }
    file.extend(0u64.to_le_bytes());
    file.extend(img.as_raw());
    gated_read("bigtiff", &file);
}

/// A cursor file (type 2) whose one image is a PNG.
#[test]
fn a_cursor_file_holding_a_code_is_read() {
    let img = grey(URL);
    let side = u8::try_from(img.width()).unwrap();
    let png = encoded(DynamicImage::ImageLuma8(img), ImageFormat::Png);
    let mut file = vec![0, 0, 2, 0, 1, 0, side, side, 0, 0, 5, 0, 7, 0];
    file.extend((png.len() as u32).to_le_bytes());
    file.extend(22u32.to_le_bytes());
    file.extend(png);
    gated_read("cursor", &file);
}

/// An icon file (type 1) whose one image is a PNG.
#[test]
fn an_icon_file_holding_a_code_is_read() {
    let img = grey(URL);
    let side = u8::try_from(img.width()).unwrap();
    let png = encoded(DynamicImage::ImageLuma8(img), ImageFormat::Png);
    let mut file = vec![0, 0, 1, 0, 1, 0, side, side, 0, 0, 1, 0, 32, 0];
    file.extend((png.len() as u32).to_le_bytes());
    file.extend(22u32.to_le_bytes());
    file.extend(png);
    gated_read("icon", &file);
}

/// What starts with a zero and a small number is not an icon or a cursor for
/// that: a chunk of 256 or 512 bytes in an iWork archive starts `00 00 01 00`
/// or `00 00 02 00`. Not an image, and no error either.
#[test]
fn a_file_that_starts_like_an_icon_or_a_cursor_but_has_no_directory_is_not_an_image() {
    for kind in [1u8, 2] {
        let mut file = vec![0, 0, kind, 0, 7, 0, 0, 0, 0, 0x49, 0x92, 0x24];
        file.resize(590, 0);
        assert!(!wants(&file[..64], None), "type {kind}: the gate");
        assert_eq!(search(&file, None, &unlimited()), None, "type {kind}");
    }
}

/// A Targa file: no signature, so only its header says what it is.
#[test]
fn a_targa_file_holding_a_code_is_read() {
    let img = grey(URL);
    let (w, h) = img.dimensions();
    // Grey, 8 bits, uncompressed, rows from the top.
    let mut file = vec![0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    file.extend((w as u16).to_le_bytes());
    file.extend((h as u16).to_le_bytes());
    file.extend([8, 0x20]);
    file.extend(img.as_raw());
    gated_read("targa", &file);
}

/// A file that has the header of a Targa file, and declares more pixels than
/// it holds, is not an image: it is not reported as one too large to decode.
#[test]
fn a_binary_file_with_a_targa_header_is_not_an_image() {
    let mut file = vec![0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    file.extend(60_000u16.to_le_bytes());
    file.extend(60_000u16.to_le_bytes());
    file.extend([24, 0]);
    file.resize(200, 7);
    assert!(wants(&file, None));
    assert_eq!(search(&file, None, &unlimited()), None);
}

/// A GIF of `frames`, all of one size.
fn gif_of(frames: &[GrayImage]) -> Vec<u8> {
    use image::Frame;
    use image::codecs::gif::{GifEncoder, Repeat};
    let mut out = Vec::new();
    {
        let mut e = GifEncoder::new(&mut out);
        e.set_repeat(Repeat::Infinite).unwrap();
        for f in frames {
            let rgba = DynamicImage::ImageLuma8(f.clone()).to_rgba8();
            e.encode_frame(Frame::new(rgba)).unwrap();
        }
    }
    out
}

/// A PNG chunk: its length, type, data and CRC.
fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(kind);
    crc.update(data);
    let mut c = (data.len() as u32).to_be_bytes().to_vec();
    c.extend_from_slice(kind);
    c.extend_from_slice(data);
    c.extend_from_slice(&crc.sum().to_be_bytes());
    c
}

/// The chunks of a PNG file: (type, data).
fn chunks(png: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
    let mut at = 8;
    let mut out = Vec::new();
    while at + 8 <= png.len() {
        let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        let kind: [u8; 4] = png[at + 4..at + 8].try_into().unwrap();
        out.push((kind, png[at + 8..at + 8 + len].to_vec()));
        at += 12 + len;
    }
    out
}

/// An animated PNG of `frames`, all of one size, the first the default image.
fn apng_of(frames: &[GrayImage]) -> Vec<u8> {
    let pngs: Vec<_> = frames
        .iter()
        .map(|f| {
            chunks(&encoded(
                DynamicImage::ImageLuma8(f.clone()),
                ImageFormat::Png,
            ))
        })
        .collect();
    let (w, h) = frames[0].dimensions();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &pngs[0][0].1));
    let mut actl = (frames.len() as u32).to_be_bytes().to_vec();
    actl.extend(0u32.to_be_bytes());
    out.extend(chunk(b"acTL", &actl));
    let mut seq = 0u32;
    for (k, png) in pngs.iter().enumerate() {
        let mut fctl = seq.to_be_bytes().to_vec();
        seq += 1;
        for v in [w, h, 0, 0] {
            fctl.extend(v.to_be_bytes());
        }
        // A tenth of a second, no disposal, no blending.
        fctl.extend([0, 1, 0, 10, 0, 0]);
        out.extend(chunk(b"fcTL", &fctl));
        for (kind, data) in png.iter().filter(|c| &c.0 == b"IDAT") {
            if k == 0 {
                out.extend(chunk(kind, data));
            } else {
                let mut fdat = seq.to_be_bytes().to_vec();
                seq += 1;
                fdat.extend_from_slice(data);
                out.extend(chunk(b"fdAT", &fdat));
            }
        }
    }
    out.extend(chunk(b"IEND", &[]));
    out
}

/// An animated WebP of `frames`, all of one size, each lossless.
fn webp_of(frames: &[GrayImage]) -> Vec<u8> {
    let (w, h) = frames[0].dimensions();
    let le24 = |v: u32| v.to_le_bytes()[..3].to_vec();
    let riff_chunk = |kind: &[u8; 4], data: &[u8]| {
        let mut c = kind.to_vec();
        c.extend((data.len() as u32).to_le_bytes());
        c.extend_from_slice(data);
        if data.len() % 2 == 1 {
            c.push(0);
        }
        c
    };
    let mut body = b"WEBP".to_vec();
    let mut vp8x = vec![0x12, 0, 0, 0];
    vp8x.extend(le24(w - 1));
    vp8x.extend(le24(h - 1));
    body.extend(riff_chunk(b"VP8X", &vp8x));
    body.extend(riff_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]));
    for f in frames {
        let mut single = Vec::new();
        image::codecs::webp::WebPEncoder::new_lossless(&mut single)
            .encode(
                DynamicImage::ImageLuma8(f.clone()).to_rgba8().as_raw(),
                w,
                h,
                image::ExtendedColorType::Rgba8,
            )
            .unwrap();
        // RIFF, its size, WEBP, then the chunk of the image.
        let mut anmf = [le24(0), le24(0), le24(w - 1), le24(h - 1), le24(100)].concat();
        anmf.push(0);
        anmf.extend_from_slice(&single[12..]);
        body.extend(riff_chunk(b"ANMF", &anmf));
    }
    let mut out = b"RIFF".to_vec();
    out.extend((body.len() as u32).to_le_bytes());
    out.extend(body);
    out
}

/// An icon file of the images, as PNGs, in the order given.
fn ico_of(images: &[GrayImage]) -> Vec<u8> {
    let pngs: Vec<_> = images
        .iter()
        .map(|i| encoded(DynamicImage::ImageLuma8(i.clone()), ImageFormat::Png))
        .collect();
    let mut out = vec![0, 0, 1, 0];
    out.extend((images.len() as u16).to_le_bytes());
    let mut at = 6 + 16 * images.len();
    for (img, png) in images.iter().zip(&pngs) {
        let side = |n: u32| if n >= 256 { 0 } else { n as u8 };
        out.extend([side(img.width()), side(img.height()), 0, 0, 1, 0, 32, 0]);
        out.extend((png.len() as u32).to_le_bytes());
        out.extend((at as u32).to_le_bytes());
        at += png.len();
    }
    for png in pngs {
        out.extend(png);
    }
    out
}

/// A QR code, and `blank` images of its size, the code last.
fn code_after(blank: usize) -> Vec<GrayImage> {
    let code = grey(URL);
    let mut frames =
        vec![GrayImage::from_pixel(code.width(), code.height(), image::Luma([255])); blank];
    frames.push(code);
    frames
}

/// The code is in the last frame of an animation, which is read whole: the
/// first picture of the file is not all of it.
#[test]
fn every_frame_of_an_animation_is_read() {
    let frames = code_after(2);
    let files = [
        ("GIF", gif_of(&frames)),
        ("APNG", apng_of(&frames)),
        ("WebP", webp_of(&frames)),
    ];
    for (what, file) in files {
        let f = read(&file);
        assert_eq!(f.payloads, [URL], "{what}");
        assert_eq!(f.cut, None, "{what}");
        // Frames past the limit are said, and not read.
        for (max, reads) in [(1, false), (2, false), (3, true)] {
            let limits = Limits {
                max_frames: Some(max),
                ..Limits::default()
            };
            let f = find(&file, 1 << 28, &limits).unwrap();
            assert_eq!(f.payloads.is_empty(), !reads, "{what} {max}");
            assert_eq!(f.cut.is_some(), !reads, "{what} {max}");
            if !reads {
                assert!(
                    f.cut.unwrap().contains(&format!("more than {max} frames")),
                    "{what}"
                );
            }
        }
        // `None` reads them all.
        let all = Limits {
            max_frames: None,
            ..Limits::default()
        };
        assert_eq!(
            find(&file, 1 << 28, &all).unwrap().payloads,
            [URL],
            "{what}"
        );
    }
}

/// Each frame is searched as an image of its own: under the limit on pixels,
/// and the same code in every frame is said once.
#[test]
fn each_frame_is_held_to_the_limits_of_an_image_and_a_repeated_code_is_one() {
    let code = grey(URL);
    let file = gif_of(&[code.clone(), code.clone(), code.clone()]);
    assert_eq!(read(&file).payloads, [URL]);
    let small = Limits {
        max_pixels: Some(u64::from(code.width() * code.height()) - 1),
        ..Limits::default()
    };
    let f = find(&file, 1 << 28, &small).unwrap();
    assert!(f.payloads.is_empty());
    assert!(f.cut.unwrap().contains("-pixel limit"));
}

/// A file that is not animated is the one picture it was.
#[test]
fn a_file_that_holds_one_picture_is_read_as_before() {
    let png = encoded(DynamicImage::ImageLuma8(grey(URL)), ImageFormat::Png);
    let limits = Limits {
        max_frames: Some(1),
        ..Limits::default()
    };
    assert_eq!(find(&png, 1 << 28, &limits).unwrap().payloads, [URL]);
    let gif = gif_of(&[grey(URL)]);
    let f = find(&gif, 1 << 28, &limits).unwrap();
    assert_eq!((f.payloads, f.cut), (vec![URL.to_string()], None));
}

/// A JBIG2 file of `pages` pages of 8 by 8 pixels, each a page information
/// segment and nothing drawn.
#[cfg(feature = "jbig2")]
fn jbig2_pages(pages: u32) -> Vec<u8> {
    let mut file = b"\x97JB2\r\n\x1a\n\x01".to_vec();
    file.extend(pages.to_be_bytes());
    for page in 1..=pages {
        let n = page as u8 * 2;
        // Segment number, type 48 (page information), no referred-to
        // segments, the page, 19 bytes of data.
        file.extend([0, 0, 0, n, 0x30, 0, page as u8, 0, 0, 0, 19]);
        file.extend(8u32.to_be_bytes());
        file.extend(8u32.to_be_bytes());
        file.extend([0; 11]);
        // The end of the page.
        file.extend([0, 0, 0, n + 1, 0x31, 0, page as u8, 0, 0, 0, 0]);
    }
    file
}

/// What is past the first page of a JBIG2 file is not read, and the search
/// says so; the one page of a file that has one is read.
#[cfg(feature = "jbig2")]
#[test]
fn the_pages_of_a_jbig2_file_past_the_first_are_said_not_read() {
    let one = search(&jbig2_pages(1), None, &unlimited()).unwrap();
    assert_eq!(one, Found::default());
    let two = search(&jbig2_pages(2), None, &unlimited()).unwrap();
    assert!(two.payloads.is_empty() && two.cut.is_none());
    assert!(
        two.unread
            .unwrap()
            .contains("pages of a JBIG2 file past the first")
    );
}

/// The entries of an icon file are each read, the smaller ones too.
#[test]
fn every_entry_of_an_icon_file_is_read() {
    let code = grey(URL);
    let big = GrayImage::from_pixel(code.width() + 50, code.height() + 50, image::Luma([255]));
    let file = ico_of(&[big, code]);
    assert!(wants(&file[..64], None));
    assert_eq!(read(&file).payloads, [URL]);
    let one = Limits {
        max_frames: Some(1),
        ..Limits::default()
    };
    let f = find(&file, 1 << 28, &one).unwrap();
    assert!(f.payloads.is_empty());
    assert!(f.cut.unwrap().contains("more than 1 frames"));
}

/// The codes the pages of a PDF draw (feature `text-pdf`): shapes, glyphs and
/// inline pictures, not pictures stored in the file.
#[cfg(feature = "text-pdf")]
mod drawn {
    use super::*;

    /// A PDF whose object `n` is `objects[n - 1]`, the first being the catalog.
    fn pdf(objects: &[String]) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n".to_vec();
        let mut at = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            at.push(out.len());
            out.extend(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
        for offset in at {
            out.extend(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    fn stream(dict: &str, data: &str) -> String {
        format!(
            "<< {dict} /Length {} >>\nstream\n{data}\nendstream",
            data.len()
        )
    }

    /// A PDF of pages of 300 by 300 points, each drawing its own content, with
    /// `resources` (the body of every page's resources dictionary), `catalog`
    /// (more entries of the catalog) and `extra` objects from the number
    /// after the pages' and contents'.
    fn pages_pdf(contents: &[String], resources: &str, catalog: &str, extra: &[String]) -> Vec<u8> {
        pages_pdf_with("", contents, resources, catalog, extra)
    }

    /// [`pages_pdf`] with more entries (`page`) in each page's dictionary.
    fn pages_pdf_with(
        page: &str,
        contents: &[String],
        resources: &str,
        catalog: &str,
        extra: &[String],
    ) -> Vec<u8> {
        let kids: String = (0..contents.len())
            .map(|i| format!("{} 0 R ", 3 + 2 * i))
            .collect();
        let mut objects = vec![
            format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
            format!(
                "<< /Type /Pages /Kids [{kids}] /Count {} >>",
                contents.len()
            ),
        ];
        for (i, content) in contents.iter().enumerate() {
            objects.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] {page} /Contents {} 0 R \
                 /Resources << {resources} >> >>",
                4 + 2 * i
            ));
            objects.push(stream("", content));
        }
        objects.extend(extra.iter().cloned());
        pdf(&objects)
    }

    /// The object number of the first of `extra`.
    fn first_extra(pages: usize) -> usize {
        3 + 2 * pages
    }

    fn page_pdf(content: &str, resources: &str, catalog: &str, extra: &[String]) -> Vec<u8> {
        pages_pdf(&[content.to_string()], resources, catalog, extra)
    }

    /// The code for `URL` as `(column, row from the top, side)` of its modules.
    fn dark_modules() -> (usize, Vec<(usize, usize)>) {
        let code = qrcode::QrCode::new(URL.as_bytes()).unwrap();
        let n = code.width();
        let dark = code
            .to_colors()
            .into_iter()
            .enumerate()
            .filter(|(_, c)| *c == qrcode::Color::Dark)
            .map(|(i, _)| (i % n, i / n))
            .collect();
        (n, dark)
    }

    /// Where the module `(column, row)` of a code of `n` modules of 4 points
    /// has its lower left corner: the code is 60 points from the page's edges.
    fn corner(n: usize, (column, row): (usize, usize)) -> (f64, f64) {
        (
            60.0 + 4.0 * column as f64,
            60.0 + 4.0 * (n - 1 - row) as f64,
        )
    }

    /// The code as one `re f` square to a dark module.
    fn squares() -> String {
        squares_of(4.0)
    }

    /// The same, with modules of `side` points and the code's lower left
    /// corner 60 points from the page's.
    fn squares_of(side: f64) -> String {
        squares_at(side, 60.0)
    }

    /// The same, with its lower left corner `origin` points from the page's.
    fn squares_at(side: f64, origin: f64) -> String {
        let (n, dark) = dark_modules();
        let mut out = String::from("0 g\n");
        for (column, row) in dark {
            let (x, y) = (
                origin + side * column as f64,
                origin + side * (n - 1 - row) as f64,
            );
            out += &format!("{x} {y} {side} {side} re f\n");
        }
        out
    }

    fn read_pdf(file: &[u8], settings: &Settings) -> Found {
        let limits = exav_unpack::Limits::default();
        exav_render::qr::search("code.pdf", file, None, settings, &limits)
            .expect("a PDF is searched")
    }

    fn read_whole(file: &[u8]) -> Found {
        read_pdf(file, &unlimited())
    }

    #[test]
    fn a_code_drawn_as_filled_squares_is_read() {
        let file = page_pdf(&squares(), "", "", &[]);
        assert!(exav_render::qr::wants("code.pdf", &file.as_slice(), None));
        let f = read_whole(&file);
        assert_eq!(f.payloads, [URL]);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// A code drawn light on a dark ground, as a picture of one is read: one
    /// black square for the code and its quiet zone, then a white square to
    /// each dark module.
    #[test]
    fn a_code_drawn_light_on_a_dark_ground_is_read() {
        let (n, dark) = dark_modules();
        let ground = 4 * (n + 8);
        let mut content = format!("0 g 44 44 {ground} {ground} re f 1 g\n");
        for module in dark {
            let (x, y) = corner(n, module);
            content += &format!("{x} {y} 4 4 re f\n");
        }
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// The scale it is drawn at comes from the size of its shapes: a code of
    /// one millimetre modules and one of a centimetre are each read.
    #[test]
    fn a_code_is_read_whatever_the_size_of_its_modules() {
        for side in [2.83, 6.5] {
            let f = read_whole(&page_pdf(&squares_of(side), "", "", &[]));
            assert_eq!(f.payloads, [URL], "modules of {side} points");
        }
    }

    /// The page is its crop box: a code that lies in a crop box that does not
    /// start at the origin is on the page.
    #[test]
    fn a_code_on_a_page_with_a_crop_box_is_read() {
        let file = pages_pdf_with(
            "/CropBox [100 100 300 300]",
            &[squares_at(4.0, 120.0)],
            "",
            "",
            &[],
        );
        assert_eq!(read_whole(&file).payloads, [URL]);
    }

    /// One path, the code's whole square and a square for each light module,
    /// is a code only where the even-odd rule leaves the light modules out.
    #[test]
    fn a_code_drawn_as_one_path_with_the_even_odd_rule_is_read() {
        let (n, dark) = dark_modules();
        let mut content = format!("0 g\n60 60 {0} {0} re\n", 4 * n);
        for row in 0..n {
            for column in 0..n {
                if !dark.contains(&(column, row)) {
                    let (x, y) = corner(n, (column, row));
                    content += &format!("{x} {y} 4 4 re\n");
                }
            }
        }
        content += "f*\n";
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
    }

    /// A Type 3 font whose glyph `a` is a square and `b` is nothing, and a
    /// line of text for each row of the code.
    #[test]
    fn a_code_drawn_as_glyphs_of_a_type_3_font_is_read() {
        let (n, dark) = dark_modules();
        let mut content = String::new();
        for row in 0..n {
            let text: String = (0..n)
                .map(|c| if dark.contains(&(c, row)) { 'a' } else { 'b' })
                .collect();
            let (x, y) = corner(n, (0, row));
            content += &format!("BT /F1 4 Tf {x} {y} Td ({text}) Tj ET\n");
        }
        let at = first_extra(1);
        let font = "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
                    /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /d 6 0 R /l 7 0 R >> \
                    /Encoding << /Type /Encoding /Differences [97 /d /l] >> \
                    /FirstChar 97 /LastChar 98 /Widths [1000 1000] >>";
        assert_eq!(at, 5);
        let extra = [
            font.to_string(),
            stream("", "1000 0 0 0 1000 1000 d1 0 0 1000 1000 re f"),
            stream("", "1000 0 d0"),
        ];
        let f = read_whole(&page_pdf(&content, "/Font << /F1 5 0 R >>", "", &extra));
        assert_eq!(f.payloads, [URL]);
    }

    /// A glyph whose program shows text in its own font draws itself again
    /// at each level: read on half the stack of a Windows main thread, the
    /// smallest a scan runs on, the page ends as not read whole.
    #[test]
    fn a_glyph_that_shows_its_own_font_is_not_followed_without_end_and_says_so() {
        let font = "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
                    /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /g 6 0 R >> \
                    /Encoding << /Type /Encoding /Differences [97 /g] >> \
                    /FirstChar 97 /LastChar 97 /Widths [1000] >>";
        let extra = [
            font.to_string(),
            stream("", "1000 0 d0 BT /F1 4 Tf (a) Tj ET"),
        ];
        let file = page_pdf(
            "BT /F1 4 Tf 60 60 Td (a) Tj ET",
            "/Font << /F1 5 0 R >>",
            "",
            &extra,
        );
        let f = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || read_whole(&file))
            .unwrap()
            .join()
            .unwrap();
        assert!(f.payloads.is_empty());
        assert!(f.unread.unwrap().contains("nests"));
    }

    /// What a clip leaves out is not seen, so it does not hide the code: a
    /// black page drawn under a clip elsewhere.
    #[test]
    fn a_shape_drawn_under_a_clip_is_drawn_only_where_the_clip_lets_it() {
        let content = format!("{}q 250 250 40 40 re W n 0 0 300 300 re f Q\n", squares());
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
    }

    /// Generators draw a rectangle to a run of modules, a little taller than a
    /// module so that rows do not show a seam.
    #[test]
    fn a_code_drawn_as_runs_of_modules_a_little_too_tall_is_read() {
        let (n, dark) = dark_modules();
        let mut content = String::from("0 g\n");
        for row in 0..n {
            let mut column = 0;
            while column < n {
                if !dark.contains(&(column, row)) {
                    column += 1;
                    continue;
                }
                let start = column;
                while column < n && dark.contains(&(column, row)) {
                    column += 1;
                }
                let (x, y) = corner(n, (start, row));
                content += &format!("{x} {y} {} 4.2 re f\n", 4 * (column - start));
            }
        }
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
    }

    /// The thin ruled lines of a table are many small shapes of one size, but
    /// not a code: no grid is made for them, so no limit is met.
    #[test]
    fn a_ruled_table_is_not_taken_for_a_code() {
        let mut content = String::from("0 g\n");
        for i in 0..40 {
            let at = f64::from(i) * 7.5;
            content += &format!("{at} 0 0.25 300 re f\n0 {at} 300 0.25 re f\n");
        }
        let settings = Settings {
            max_grid_cells: Some(100_000),
            ..unlimited()
        };
        let f = read_pdf(&page_pdf(&content, "", "", &[]), &settings);
        assert_eq!(f, Found::default());
    }

    /// A clip with no area on the page lets nothing through.
    #[test]
    fn a_shape_drawn_under_a_clip_outside_the_page_is_not_drawn() {
        let content = format!("{}q 400 400 40 40 re W n 0 0 300 300 re f Q\n", squares());
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
    }

    /// Each module is a square the tiling pattern's cell fills.
    #[test]
    fn a_code_filled_with_a_tiling_pattern_is_read() {
        let (n, dark) = dark_modules();
        let mut content = String::from("/Pattern cs /P1 scn\n");
        for m in dark {
            let (x, y) = corner(n, m);
            content += &format!("{x} {y} 4 4 re f\n");
        }
        let cell = stream(
            "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 4 4] \
             /XStep 4 /YStep 4 /Resources << >>",
            "0 g 0 0 4 4 re f",
        );
        let f = read_whole(&page_pdf(&content, "/Pattern << /P1 5 0 R >>", "", &[cell]));
        assert_eq!(f.payloads, [URL]);
    }

    /// A line as wide as a module is a module.
    #[test]
    fn a_code_drawn_with_thick_strokes_is_read() {
        let (n, dark) = dark_modules();
        let mut content = String::from("0 G 4 w 0 J\n");
        for m in dark {
            let (x, y) = corner(n, m);
            content += &format!("{x} {} m {} {} l S\n", y + 2.0, x + 4.0, y + 2.0);
        }
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
    }

    /// A line to a row of the code, dashed where the row is light.
    #[test]
    fn a_code_drawn_as_dashed_lines_is_read() {
        let (n, dark) = dark_modules();
        let mut content = String::from("0 G 4 w 0 J\n");
        for row in 0..n {
            let mut runs: Vec<usize> = Vec::new();
            let mut on = true;
            let mut length = 0;
            for column in 0..n {
                if dark.contains(&(column, row)) != on {
                    runs.push(length);
                    (on, length) = (!on, 0);
                }
                length += 1;
            }
            runs.push(length);
            let pattern: Vec<String> = runs.iter().map(|r| (r * 4).to_string()).collect();
            let (x, y) = corner(n, (0, row));
            content += &format!(
                "[{}] 0 d {x} {} m {} {} l S\n",
                pattern.join(" "),
                y + 2.0,
                x + 4.0 * n as f64,
                y + 2.0
            );
        }
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
    }

    /// The appearance of an annotation paints the page too.
    #[test]
    fn a_code_in_the_appearance_of_an_annotation_is_read() {
        let annotation = "<< /Type /Annot /Subtype /Stamp /Rect [0 0 300 300] /F 4 \
                          /AP << /N 6 0 R >> >>";
        let appearance = stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 300 300]",
            &squares(),
        );
        let file = pages_pdf_with(
            "/Annots [5 0 R]",
            &["0 g\n".to_string()],
            "",
            "",
            &[annotation.to_string(), appearance],
        );
        assert_eq!(read_whole(&file).payloads, [URL]);
    }

    /// The code is drawn as it is, and the scan is not clean: a soft mask is
    /// not modelled.
    #[test]
    fn a_code_under_a_soft_mask_is_read_and_says_it_may_differ() {
        let content = format!("/G1 gs\n{}", squares());
        let resources =
            "/ExtGState << /G1 << /SMask << /Type /Mask /S /Luminosity /G 5 0 R >> >> >>";
        let mask = stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 300 300] \
             /Group << /S /Transparency /CS /DeviceGray >>",
            "1 g 0 0 300 300 re f",
        );
        let f = read_whole(&page_pdf(&content, resources, "", &[mask]));
        assert_eq!(f.payloads, [URL]);
        assert!(f.unread.unwrap().contains("a soft mask"));
    }

    #[test]
    fn a_shading_over_a_code_is_not_drawn_and_says_so() {
        let content = format!("{}/S1 sh\n", squares());
        let shading = "<< /ShadingType 2 /ColorSpace /DeviceGray /Coords [0 0 300 0] \
                       /Function << /FunctionType 2 /Domain [0 1] /C0 [1] /C1 [0] /N 1 >> >>";
        let f = read_whole(&page_pdf(
            &content,
            "/Shading << /S1 5 0 R >>",
            "",
            &[shading.into()],
        ));
        assert!(f.unread.unwrap().contains("a shading"));
    }

    #[test]
    fn a_page_that_draws_a_layer_hidden_by_default_says_so() {
        let content = format!("{}/OC /MC0 BDC 0 0 10 10 re f EMC\n", squares());
        let catalog = "/OCProperties << /OCGs [5 0 R] /D << /OFF [5 0 R] >> >>";
        let layer = "<< /Type /OCG /Name (hidden) >>";
        let f = read_whole(&page_pdf(
            &content,
            "/Properties << /MC0 5 0 R >>",
            catalog,
            &[layer.into()],
        ));
        assert!(f.unread.unwrap().contains("hidden by default"));
    }

    /// A form hidden by its own `/OC` entry is skipped by the interpreter
    /// without a word to the reader of the page: the page says so. One whose
    /// group is on is drawn, and is not said.
    #[test]
    fn a_form_hidden_by_its_own_oc_entry_says_so() {
        let form = |oc: &str| {
            stream(
                &format!("/Type /XObject /Subtype /Form /BBox [0 0 300 300] /OC {oc}"),
                "0 g 0 0 10 10 re f",
            )
        };
        let catalog = "/OCProperties << /OCGs [6 0 R 7 0 R] /D << /OFF [6 0 R] >> >>";
        let layers = [
            "<< /Type /OCG /Name (hidden) >>",
            "<< /Type /OCG /Name (on) >>",
        ];
        let page = |oc: &str| {
            let extra = [form(oc), layers[0].into(), layers[1].into()];
            page_pdf(&squares(), "/XObject << /Fm1 5 0 R >>", catalog, &extra)
        };
        let hidden = read_whole(&page("6 0 R"));
        assert_eq!(hidden.payloads, [URL]);
        assert!(hidden.unread.unwrap().contains("hidden by default"));
        assert_eq!(read_whole(&page("7 0 R")).unread, None);
    }

    /// The resources of the forms among a page's are looked into too: an image
    /// hidden by its own `/OC` entry, in the resources of a form that a form
    /// of the page's names, is found.
    #[test]
    fn a_hidden_image_in_the_resources_of_a_form_is_found() {
        let catalog = "/OCProperties << /OCGs [8 0 R] /D << /OFF [8 0 R] >> >>";
        let form = |name: &str, next: &str| {
            stream(
                &format!(
                    "/Type /XObject /Subtype /Form /BBox [0 0 300 300] \
                     /Resources << /XObject << /{name} {next} 0 R >> >>"
                ),
                "",
            )
        };
        let image = stream(
            "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
             /ColorSpace /DeviceGray /OC 8 0 R",
            "x",
        );
        let layer = "<< /Type /OCG /Name (hidden) >>";
        let file = page_pdf(
            &squares(),
            "/XObject << /A 5 0 R >>",
            catalog,
            &[form("B", "6"), form("Im", "7"), image, layer.into()],
        );
        let f = read_whole(&file);
        assert!(f.unread.unwrap().contains("hidden by default"));
    }

    /// A form is followed once, however many names it has: a chain of forms
    /// that each name the next twice is walked in a few steps, not in as many
    /// as there are ways down it.
    #[test]
    fn a_form_the_resources_name_twice_is_followed_once() {
        let forms = 20;
        let layer = 5 + forms;
        let catalog =
            format!("/OCProperties << /OCGs [{layer} 0 R] /D << /OFF [{layer} 0 R] >> >>");
        let mut objects: Vec<String> = (0..forms)
            .map(|i| {
                let next = 6 + i;
                stream(
                    &format!(
                        "/Type /XObject /Subtype /Form /BBox [0 0 300 300] \
                         /Resources << /XObject << /a {next} 0 R /b {next} 0 R >> >>"
                    ),
                    "",
                )
            })
            .collect();
        objects.push("<< /Type /OCG /Name (hidden) >>".into());
        let file = page_pdf(&squares(), "/XObject << /F 5 0 R >>", &catalog, &objects);
        let few = Settings {
            max_draw_ops: Some(10_000),
            ..unlimited()
        };
        let f = read_pdf(&file, &few);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// What the page's resources hold counts toward its shapes: a page that
    /// names more forms than the limit lets it draw is cut, and says so.
    #[test]
    fn looking_into_the_resources_of_a_page_is_bounded_by_its_draw_ops() {
        let catalog = "/OCProperties << /OCGs [5 0 R] /D << /OFF [5 0 R] >> >>";
        let layer = "<< /Type /OCG /Name (hidden) >>";
        let names: String = (0..50).map(|i| format!("/F{i} 5 0 R ")).collect();
        let file = page_pdf(
            "0 g\n",
            &format!("/XObject << {names} >>"),
            catalog,
            &[layer.into()],
        );
        let few = Settings {
            max_draw_ops: Some(10),
            ..unlimited()
        };
        assert!(
            read_pdf(&file, &few)
                .cut
                .unwrap()
                .contains("--max-qr-draw-ops")
        );
        assert_eq!(read_whole(&file).cut, None);
    }

    /// A PDF encrypted with a user password is not read, and says so.
    #[test]
    fn an_encrypted_pdf_is_not_examined_and_says_so() {
        let path = format!(
            "{}/../exav-unpack/tests/fixtures/pdf/page_user_password_aes_256.pdf",
            env!("CARGO_MANIFEST_DIR")
        );
        let f = read_whole(&std::fs::read(path).unwrap());
        assert!(f.payloads.is_empty());
        assert!(f.unread.unwrap().contains("encrypted"));
    }

    /// A code in a picture drawn inline in the content, which is no member of
    /// the file, is read as a picture.
    #[test]
    fn a_code_in_an_inline_picture_is_read() {
        let picture = grey(URL);
        let (w, h) = picture.dimensions();
        let hex: String = picture
            .as_raw()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let content = format!(
            "q 132 0 0 132 60 60 cm\nBI /W {w} /H {h} /BPC 8 /CS /G /F /AHx ID {hex}> EI Q\n"
        );
        let f = read_whole(&page_pdf(&content, "", "", &[]));
        assert_eq!(f.payloads, [URL]);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// The cells of a tiling pattern count toward the shapes of a page: a
    /// pattern whose cell draws nothing and is a hundredth of a point wide
    /// would take for ever to tile a page (the cells are counted before any
    /// is drawn, and each tile is a shape of its own as it is drawn).
    #[test]
    fn the_cells_of_a_tiling_pattern_are_counted_before_they_are_drawn() {
        let cell = stream(
            "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 0.01 0.01] \
             /XStep 0.01 /YStep 0.01 /Resources << >>",
            "",
        );
        let content = "/Pattern cs /P1 scn 0 0 300 300 re f\n";
        let file = page_pdf(content, "/Pattern << /P1 5 0 R >>", "", &[cell]);
        let few = Settings {
            max_draw_ops: Some(1000),
            ..unlimited()
        };
        let f = read_pdf(&file, &few);
        assert!(f.cut.unwrap().contains("--max-qr-draw-ops"));
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The content of a page that draws an inline picture: `dict` is the
    /// entries of its dictionary, `data` what follows `ID`.
    fn inline(dict: &str, data: &str) -> String {
        format!("q 132 0 0 132 60 60 cm\nBI {dict} ID {data} EI Q\n")
    }

    /// An inline picture is read as an image object is: its filters undone by
    /// the bounded decoders, the keys and filter names in the short forms of
    /// an inline dictionary, and the samples read through the picture reader.
    #[test]
    fn a_code_in_a_deflated_inline_picture_is_read() {
        use std::io::Write;
        let picture = grey(URL);
        let (w, h) = picture.dimensions();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(picture.as_raw()).unwrap();
        let data = format!("{}>", hex(&z.finish().unwrap()));
        let dict = format!("/W {w} /H {h} /BPC 8 /CS /G /F [/AHx /Fl]");
        let f = read_whole(&page_pdf(&inline(&dict, &data), "", "", &[]));
        assert_eq!(f.payloads, [URL]);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// A JPEG drawn inline is a file, read as the file it is.
    #[test]
    fn a_code_in_an_inline_jpeg_is_read() {
        let side = modules(URL, 1).0 * 8;
        let data = format!("{}>", hex(&qr_jpeg(URL)));
        let dict = format!("/W {side} /H {side} /BPC 8 /CS /G /F [/AHx /DCT]");
        let f = read_whole(&page_pdf(&inline(&dict, &data), "", "", &[]));
        assert_eq!(f.payloads, [URL]);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// An inline picture whose colour space is a name is read in the colour
    /// space the page's resources give that name, as the interpreter takes it:
    /// an indexed one (index `i` is the grey `i`) and one by its profile. A name
    /// the page does not have is not read, and the page says so.
    #[test]
    fn an_inline_picture_in_a_colour_space_the_page_names_is_read() {
        let picture = grey(URL);
        let (w, h) = picture.dimensions();
        let data = format!("{}>", hex(picture.as_raw()));
        let palette: String = (0..=255u8).map(|i| format!("{i:02x}")).collect();
        let resources = format!(
            "/ColorSpace << /Pal [/Indexed /DeviceGray 255 <{palette}>] /Icc [/ICCBased 5 0 R] >>"
        );
        let profile = stream("/N 1", "");
        for name in ["Pal", "Icc"] {
            let dict = format!("/W {w} /H {h} /BPC 8 /CS /{name} /F /AHx");
            let file = page_pdf(
                &inline(&dict, &data),
                &resources,
                "",
                std::slice::from_ref(&profile),
            );
            let f = read_whole(&file);
            assert_eq!(f.payloads, [URL], "{name}");
            assert_eq!((f.cut, f.unread), (None, None), "{name}");
        }
        let dict = format!("/W {w} /H {h} /BPC 8 /CS /Absent /F /AHx");
        let f = read_whole(&page_pdf(&inline(&dict, &data), &resources, "", &[profile]));
        assert!(f.payloads.is_empty());
        assert!(f.unread.unwrap().contains("inline picture"));
    }

    /// The `/ColorSpace` entry of a resources dictionary that gives `Pal` as an
    /// indexed grey palette: the identity, or the reversed one (another meaning).
    fn pal(reversed: bool) -> String {
        let palette: String = (0..=255u8)
            .map(|i| format!("{:02x}", if reversed { 255 - i } else { i }))
            .collect();
        format!("/ColorSpace << /Pal [/Indexed /DeviceGray 255 <{palette}>] >>")
    }

    /// The dictionary and the data of the inline picture of the code in `Pal`.
    fn pal_picture() -> (String, String) {
        let picture = grey(URL);
        let (w, h) = picture.dimensions();
        (
            format!("/W {w} /H {h} /BPC 8 /CS /Pal /F /AHx"),
            format!("{}>", hex(picture.as_raw())),
        )
    }

    /// hayro takes the colour space an inline picture names from the resources
    /// in force where it is drawn: those of a form, an annotation's appearance,
    /// a tiling pattern or a Type 3 glyph, when it has some. The page's
    /// definition of the name is used only when none of these defines it
    /// otherwise; if one does, the picture is not read and the page says so.
    #[test]
    fn an_inline_picture_is_not_read_when_an_object_it_may_be_in_defines_its_colour_space_otherwise()
     {
        let (dict, data) = pal_picture();
        let page = pal(false);
        let drawn = inline(&dict, &data);
        // What a glyph draws: the picture over its unit square.
        let glyph = format!("1000 0 d0\nq 1000 0 0 1000 0 0 cm\nBI {dict} ID {data} EI Q\n");
        let font = |own: &str| {
            format!(
                "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
                 /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a 6 0 R >> \
                 /Encoding << /Type /Encoding /Differences [97 /a] >> \
                 /FirstChar 97 /LastChar 97 /Widths [1000] {own} >>"
            )
        };
        let text = "BT /F1 132 Tf 60 60 Td (a) Tj ET\n";
        let file = |route: &str, same: bool| {
            let own = format!("/Resources << {} >>", pal(!same));
            let form = format!("/Type /XObject /Subtype /Form /BBox [0 0 300 300] {own}");
            match route {
                "form" => page_pdf(
                    "/Fm Do\n",
                    &format!("{page} /XObject << /Fm 5 0 R >>"),
                    "",
                    &[stream(&form, &drawn)],
                ),
                "annotation" => pages_pdf_with(
                    "/Annots [5 0 R]",
                    &["0 g\n".to_string()],
                    &page,
                    "",
                    &[
                        "<< /Type /Annot /Subtype /Stamp /Rect [0 0 300 300] /F 4 \
                         /AP << /N 6 0 R >> >>"
                            .to_string(),
                        stream(&form, &drawn),
                    ],
                ),
                "pattern" => page_pdf(
                    "/Pattern cs /P1 scn 0 0 300 300 re f\n",
                    &format!("{page} /Pattern << /P1 5 0 R >>"),
                    "",
                    &[stream(
                        &format!(
                            "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 \
                             /BBox [0 0 300 300] /XStep 300 /YStep 300 {own}"
                        ),
                        &drawn,
                    )],
                ),
                "type 3 font" => page_pdf(
                    text,
                    &format!("{page} /Font << /F1 5 0 R >>"),
                    "",
                    &[font(&own), stream("", &glyph)],
                ),
                "type 3 glyph" => page_pdf(
                    text,
                    &format!("{page} /Font << /F1 5 0 R >>"),
                    "",
                    &[font(""), stream(&own, &glyph)],
                ),
                _ => unreachable!(),
            }
        };
        for route in [
            "form",
            "annotation",
            "pattern",
            "type 3 font",
            "type 3 glyph",
        ] {
            let same = read_whole(&file(route, true));
            assert_eq!(same.payloads, [URL], "{route}, the same definition");
            let other = read_whole(&file(route, false));
            assert!(other.payloads.is_empty(), "{route}");
            let unread = other.unread.unwrap_or_default();
            assert!(unread.contains("inline picture"), "{route}: {unread:?}");
        }
    }

    /// Looking for a colour space another object defines otherwise follows a
    /// form once, however many names it has: a chain of forms that each name
    /// the next twice is walked in a few steps, not in as many as there are
    /// ways down it.
    #[test]
    fn the_colour_space_walk_follows_a_form_the_resources_name_twice_once() {
        let forms = 20;
        let mut objects: Vec<String> = (0..forms)
            .map(|i| {
                let next = 6 + i;
                stream(
                    &format!(
                        "/Type /XObject /Subtype /Form /BBox [0 0 300 300] \
                         /Resources << {} /XObject << /a {next} 0 R /b {next} 0 R >> >>",
                        pal(false)
                    ),
                    "",
                )
            })
            .collect();
        objects.push(stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 300 300]",
            "",
        ));
        let (dict, data) = pal_picture();
        let file = page_pdf(
            &inline(&dict, &data),
            &format!("{} /XObject << /F 5 0 R >>", pal(false)),
            "",
            &objects,
        );
        let few = Settings {
            max_draw_ops: Some(10_000),
            ..unlimited()
        };
        let f = read_pdf(&file, &few);
        assert_eq!(f.payloads, [URL]);
        assert_eq!((f.cut, f.unread), (None, None));
    }

    /// What the walk looks at counts toward the page's shapes: a page that
    /// names more forms than the limit lets it draw is cut, and says so, where
    /// without the limit its picture is read.
    #[test]
    fn looking_for_a_colour_space_defined_otherwise_is_bounded_by_the_draw_ops() {
        let names: String = (0..50).map(|i| format!("/F{i} 5 0 R ")).collect();
        let (dict, data) = pal_picture();
        let file = page_pdf(
            &inline(&dict, &data),
            &format!("{} /XObject << {names} >>", pal(false)),
            "",
            &[stream(
                "/Type /XObject /Subtype /Form /BBox [0 0 300 300]",
                "",
            )],
        );
        let few = Settings {
            max_draw_ops: Some(10),
            ..unlimited()
        };
        let f = read_pdf(&file, &few);
        assert!(f.payloads.is_empty());
        assert!(f.cut.unwrap().contains("--max-qr-draw-ops"));
        assert_eq!(read_whole(&file).payloads, [URL]);
    }

    /// An inline picture that does not decode is not read, and the page says
    /// so.
    #[test]
    fn an_inline_picture_that_does_not_decode_is_not_read_and_says_so() {
        let dict = "/W 2 /H 2 /BPC 8 /CS /G /F /Fl";
        let f = read_whole(&page_pdf(&inline(dict, "abcdef"), "", "", &[]));
        assert!(f.payloads.is_empty());
        assert!(f.unread.unwrap().contains("inline picture"));
    }

    /// An inline picture that decodes to more than the object limit is cut at
    /// it, and the page says so.
    #[test]
    fn an_inline_picture_that_decodes_past_the_object_limit_is_cut_and_says_so() {
        use std::io::Write;
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&[0; 100_000]).unwrap();
        let data = format!("{}>", hex(&z.finish().unwrap()));
        let dict = "/W 100 /H 1000 /BPC 8 /CS /G /F [/AHx /Fl]";
        let file = page_pdf(&inline(dict, &data), "", "", &[]);
        let mut limits = exav_unpack::Limits::default();
        limits.max_buffer_bytes = 4000;
        let f = exav_render::qr::search("code.pdf", &file, None, &unlimited(), &limits).unwrap();
        assert!(f.cut.unwrap().contains("--max-object-bytes"));
        assert_eq!(f.unread, None);
    }

    /// A page with more shapes than the limit lets it have is not read whole.
    #[test]
    fn a_page_over_the_draw_ops_limit_is_cut_and_says_so() {
        let file = page_pdf(&squares(), "", "", &[]);
        let few = Settings {
            max_draw_ops: Some(100),
            ..unlimited()
        };
        let f = read_pdf(&file, &few);
        assert!(f.payloads.is_empty());
        assert!(f.cut.unwrap().contains("--max-qr-draw-ops"));
        let enough = Settings {
            max_draw_ops: Some(100_000),
            ..unlimited()
        };
        assert_eq!(read_pdf(&file, &enough).payloads, [URL]);
    }

    /// The pages past the limit are not drawn: a code on the third is not
    /// read, and the search says why.
    #[test]
    fn the_pages_of_a_pdf_past_the_pages_limit_are_not_read_and_say_so() {
        let blank = "0 g\n".to_string();
        let file = pages_pdf(&[blank.clone(), blank, squares()], "", "", &[]);
        let two = Settings {
            max_pages: Some(2),
            ..unlimited()
        };
        let f = read_pdf(&file, &two);
        assert!(f.payloads.is_empty());
        assert!(f.cut.unwrap().contains("--max-qr-pages"));
        let three = Settings {
            max_pages: Some(3),
            ..unlimited()
        };
        let f = read_pdf(&file, &three);
        assert_eq!((f.payloads, f.cut), (vec![URL.to_string()], None));
    }

    /// A code that needs more cells than the limit lets a grid have is not
    /// read, and the search says why.
    #[test]
    fn a_drawn_code_over_the_grid_cells_limit_is_not_read_and_says_so() {
        let file = page_pdf(&squares(), "", "", &[]);
        let small = Settings {
            max_grid_cells: Some(1000),
            ..unlimited()
        };
        let f = read_pdf(&file, &small);
        assert!(f.payloads.is_empty());
        assert!(f.cut.unwrap().contains("--max-qr-grid-cells"));
        let enough = Settings {
            max_grid_cells: Some(4000),
            ..unlimited()
        };
        assert_eq!(read_pdf(&file, &enough).payloads, [URL]);
    }

    /// The seeds of `fuzz/seeds/qr_drawn`: a page for each way the tests above
    /// draw a code, and pages that hide a layer or a form, each read whole.
    /// Written, from the repository's root, with
    /// `EXAV_DEBUG_WRITE_SEEDS=$PWD/fuzz/seeds/qr_drawn cargo test -p
    /// exav-render --features qr,text-pdf --test qr write_the_fuzz_seeds --
    /// --ignored`.
    #[test]
    #[ignore = "writes the committed fuzz seeds"]
    fn write_the_fuzz_seeds() {
        use std::io::Write;
        let dir = std::env::var("EXAV_DEBUG_WRITE_SEEDS")
            .expect("EXAV_DEBUG_WRITE_SEEDS names the directory");
        let (n, dark) = dark_modules();
        let page = |content: &str| page_pdf(content, "", "", &[]);
        let mut seeds: Vec<(&str, Vec<u8>)> = vec![("squares", page(&squares()))];

        let ground = 4 * (n + 8);
        let mut content = format!("0 g 44 44 {ground} {ground} re f 1 g\n");
        let mut even_odd = format!("0 g\n60 60 {0} {0} re\n", 4 * n);
        let mut runs = String::from("0 g\n");
        let mut strokes = String::from("0 G 4 w 0 J\n");
        let mut tiled = String::from("/Pattern cs /P1 scn\n");
        let mut glyphs = String::new();
        for row in 0..n {
            let mut line = String::new();
            for column in 0..n {
                let (x, y) = corner(n, (column, row));
                if dark.contains(&(column, row)) {
                    content += &format!("{x} {y} 4 4 re f\n");
                    tiled += &format!("{x} {y} 4 4 re f\n");
                    strokes += &format!("{x} {} m {} {} l S\n", y + 2.0, x + 4.0, y + 2.0);
                    line.push('a');
                } else {
                    even_odd += &format!("{x} {y} 4 4 re\n");
                    line.push('b');
                }
            }
            let (x, y) = corner(n, (0, row));
            glyphs += &format!("BT /F1 4 Tf {x} {y} Td ({line}) Tj ET\n");
            let mut column = 0;
            while column < n {
                if !dark.contains(&(column, row)) {
                    column += 1;
                    continue;
                }
                let start = column;
                while column < n && dark.contains(&(column, row)) {
                    column += 1;
                }
                let (x, y) = corner(n, (start, row));
                runs += &format!("{x} {y} {} 4.2 re f\n", 4 * (column - start));
            }
        }
        even_odd += "f*\n";
        seeds.push(("light_on_dark", page(&content)));
        seeds.push(("even_odd", page(&even_odd)));
        seeds.push(("runs", page(&runs)));
        seeds.push(("strokes", page(&strokes)));

        let type3 = [
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /d 6 0 R /l 7 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /d /l] >> \
             /FirstChar 97 /LastChar 98 /Widths [1000 1000] >>"
                .to_string(),
            stream("", "1000 0 0 0 1000 1000 d1 0 0 1000 1000 re f"),
            stream("", "1000 0 d0"),
        ];
        seeds.push((
            "type3",
            page_pdf(&glyphs, "/Font << /F1 5 0 R >>", "", &type3),
        ));

        let cell = stream(
            "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 4 4] \
             /XStep 4 /YStep 4 /Resources << >>",
            "0 g 0 0 4 4 re f",
        );
        seeds.push((
            "tiling",
            page_pdf(&tiled, "/Pattern << /P1 5 0 R >>", "", &[cell]),
        ));

        let picture = grey(URL);
        let (w, h) = picture.dimensions();
        let samples = format!("{}>", hex(picture.as_raw()));
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(picture.as_raw()).unwrap();
        let deflated = format!("{}>", hex(&z.finish().unwrap()));
        let side = modules(URL, 1).0 * 8;
        let jpeg = format!("{}>", hex(&qr_jpeg(URL)));
        let palette: String = (0..=255u8).map(|i| format!("{i:02x}")).collect();
        let named = format!("/ColorSpace << /Pal [/Indexed /DeviceGray 255 <{palette}>] >>");
        let inline_page = |dict: String, data: &str, resources: &str| {
            page_pdf(&inline(&dict, data), resources, "", &[])
        };
        seeds.push((
            "inline",
            inline_page(format!("/W {w} /H {h} /BPC 8 /CS /G /F /AHx"), &samples, ""),
        ));
        seeds.push((
            "inline_deflate",
            inline_page(
                format!("/W {w} /H {h} /BPC 8 /CS /G /F [/AHx /Fl]"),
                &deflated,
                "",
            ),
        ));
        seeds.push((
            "inline_jpeg",
            inline_page(
                format!("/W {side} /H {side} /BPC 8 /CS /G /F [/AHx /DCT]"),
                &jpeg,
                "",
            ),
        ));
        seeds.push((
            "inline_named_space",
            inline_page(
                format!("/W {w} /H {h} /BPC 8 /CS /Pal /F [/AHx /Fl]"),
                &deflated,
                &named,
            ),
        ));

        let layer = "<< /Type /OCG /Name (hidden) >>";
        seeds.push((
            "hidden_layer",
            page_pdf(
                &format!("{}/OC /MC0 BDC 0 0 10 10 re f EMC\n", squares()),
                "/Properties << /MC0 5 0 R >>",
                "/OCProperties << /OCGs [5 0 R] /D << /OFF [5 0 R] >> >>",
                &[layer.into()],
            ),
        ));
        let form = stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 300 300] /OC 6 0 R",
            "0 g 0 0 10 10 re f",
        );
        seeds.push((
            "hidden_form",
            page_pdf(
                &squares(),
                "/XObject << /Fm1 5 0 R >>",
                "/OCProperties << /OCGs [6 0 R] /D << /OFF [6 0 R] >> >>",
                &[form, layer.into()],
            ),
        ));

        let annotation = "<< /Type /Annot /Subtype /Stamp /Rect [0 0 300 300] /F 4 \
                          /AP << /N 6 0 R >> >>";
        let appearance = stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 300 300]",
            &squares(),
        );
        seeds.push((
            "annotation",
            pages_pdf_with(
                "/Annots [5 0 R]",
                &["0 g\n".to_string()],
                "",
                "",
                &[annotation.to_string(), appearance],
            ),
        ));

        for (name, file) in seeds {
            assert_eq!(read_whole(&file).payloads, [URL], "{name}");
            assert!(file.len() < 64 * 1024, "{name}: {} bytes", file.len());
            std::fs::write(std::path::Path::new(&dir).join(format!("{name}.pdf")), file).unwrap();
        }
    }
}
