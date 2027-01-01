//! `exav_render::thumbnail`: the box, the sizes, the pixels and the reasons.

use std::io::{Cursor, Read};
use std::time::Duration;

use exav_render::image::{Channels, Format, Pixels, Samples, decode};
use exav_render::thumbnail::{Fonts, Limits, Reason, Size, Thumbnail, render};

const JPEG: &[u8] = include_bytes!("../../exav-imagehash/tests/fixtures/img/rgb.jpg");
const PAGE: &[u8] = include_bytes!("../../exav-unpack/test_data/pdf/simple_unencrypted.pdf");
const LOCKED: &[u8] =
    include_bytes!("../../exav-unpack/tests/fixtures/pdf/page_user_password_aes_256.pdf");

fn size(text: &str) -> Size {
    text.parse().unwrap()
}

fn thumb(data: &[u8], at: &str, limits: &Limits) -> Result<Thumbnail, Reason> {
    render(data, size(at), limits, &mut Fonts::default(), &[])
}

/// The thumbnail, and its pixels as RGBA.
fn drawn(data: &[u8], at: &str) -> (Thumbnail, Vec<u8>) {
    let thumbnail = thumb(data, at, &Limits::default()).unwrap();
    let pixels = decode(&thumbnail.png, Format::Png, 1 << 30).unwrap();
    assert_eq!(
        (pixels.width, pixels.height),
        (thumbnail.width, thumbnail.height)
    );
    let rgba = pixels.to_rgba8();
    (thumbnail, rgba)
}

fn sides(data: &[u8], at: &str) -> (u32, u32) {
    let (t, _) = drawn(data, at);
    (t.width, t.height)
}

fn png(width: u32, height: u32, color: png::ColorType, samples: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, width, height);
    encoder.set_color(color);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(samples).unwrap();
    writer.finish().unwrap();
    file
}

/// A TIFF header and one directory that holds the Orientation tag.
fn exif(orientation: u16) -> Vec<u8> {
    let mut tiff = b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0".to_vec();
    tiff.extend(orientation.to_le_bytes());
    tiff.extend([0; 6]);
    tiff
}

#[test]
fn a_size_is_a_number_or_a_box() {
    let boxed = |width, height| Size { width, height };
    assert_eq!(size("256"), boxed(256, 256));
    assert_eq!(size("320x180"), boxed(320, 180));
    let refused = "0 0x5 5x0 x180 320x 320X180 +256 -1 1x2x3 1.5 4294967296";
    for bad in refused.split(' ').chain(["", " 256"]) {
        assert!(bad.parse::<Size>().is_err(), "{bad:?}");
    }
}

#[test]
fn a_raster_image_is_never_enlarged() {
    assert_eq!(sides(JPEG, "500"), (97, 61));
    assert_eq!(sides(JPEG, "50x50"), (50, 31));
}

#[test]
fn a_page_is_drawn_at_the_size_that_fits_the_box() {
    // 612 by 792 points, drawn larger than its points too.
    assert_eq!(sides(PAGE, "320x180"), (139, 180));
    let limits = Limits {
        max_edge: None,
        ..Limits::default()
    };
    let large = thumb(PAGE, "1000x1000", &limits).unwrap();
    assert_eq!((large.width, large.height), (773, 1000));
}

#[test]
fn a_box_over_the_largest_edge_is_reduced_with_its_proportions() {
    let limits = Limits {
        max_edge: Some(100),
        ..Limits::default()
    };
    let t = thumb(PAGE, "4000x1000", &limits).unwrap();
    // The box is 100 by 25.
    assert_eq!((t.width, t.height), (19, 25));
}

#[test]
fn pixels_are_averaged_in_linear_light() {
    let checker = png(2, 2, png::ColorType::Grayscale, &[0, 255, 255, 0]);
    let (_, rgba) = drawn(&checker, "1");
    assert_eq!(rgba, [188, 188, 188, 255]);
}

#[test]
fn alpha_is_kept_and_weighs_the_colours() {
    let two = png(2, 1, png::ColorType::Rgba, &[255, 0, 0, 0, 0, 0, 255, 255]);
    let (_, rgba) = drawn(&two, "1");
    assert_eq!(rgba, [0, 0, 255, 128]);
}

#[test]
fn a_jpeg_is_turned_as_its_exif_says() {
    let mut body = b"Exif\0\0".to_vec();
    body.extend(exif(6));
    let mut turned = JPEG[..2].to_vec();
    turned.extend([0xFF, 0xE1]);
    turned.extend((body.len() as u16 + 2).to_be_bytes());
    turned.extend(&body);
    turned.extend(&JPEG[2..]);
    assert_eq!(sides(&turned, "500"), (61, 97));
    // The box is fitted to the turned picture.
    assert_eq!(sides(&turned, "40x97"), (40, 64));
    // A quarter turn clockwise: the top row is the left column, bottom up.
    let (_, upright) = drawn(JPEG, "500");
    let (_, rotated) = drawn(&turned, "500");
    assert_eq!(&rotated[..4], &upright[60 * 97 * 4..][..4]);
}

#[test]
fn a_png_is_turned_as_its_exif_says() {
    let mut file = Vec::new();
    let mut info = png::Info::with_size(2, 1);
    info.color_type = png::ColorType::Grayscale;
    info.exif_metadata = Some(exif(6).into());
    let mut writer = png::Encoder::with_info(&mut file, info)
        .unwrap()
        .write_header()
        .unwrap();
    writer.write_image_data(&[10, 200]).unwrap();
    writer.finish().unwrap();
    assert_eq!(sides(&file, "10"), (1, 2));
}

#[test]
fn the_png_holds_the_pixels_only() {
    let (t, _) = drawn(JPEG, "32");
    let mut at = 8;
    let mut chunks = Vec::new();
    while at < t.png.len() {
        let len = u32::from_be_bytes(t.png[at..at + 4].try_into().unwrap()) as usize;
        chunks.push(&t.png[at + 4..at + 8]);
        at += 12 + len;
    }
    chunks.dedup();
    assert_eq!(chunks, [b"IHDR", b"IDAT", b"IEND"]);
}

#[test]
fn a_picture_over_the_pixel_limit_is_too_large() {
    let limits = Limits {
        max_pixels: Some(5_000),
        ..Limits::default()
    };
    assert_eq!(thumb(JPEG, "10", &limits), Err(Reason::TooLarge));
    let limits = Limits {
        max_pixels: Some(6_000),
        ..Limits::default()
    };
    assert!(thumb(JPEG, "10", &limits).is_ok());
}

#[test]
fn no_time_is_a_timeout() {
    let limits = Limits {
        time: Some(Duration::ZERO),
        ..Limits::default()
    };
    for data in [JPEG, PAGE] {
        assert_eq!(thumb(data, "64", &limits), Err(Reason::Timeout));
    }
}

#[test]
fn a_locked_pdf_asks_for_a_password() {
    assert_eq!(
        thumb(LOCKED, "64", &Limits::default()),
        Err(Reason::Password)
    );
}

#[test]
fn a_locked_pdf_is_drawn_when_a_password_opens_it() {
    let passwords = ["nope".to_string(), "user".to_string()];
    let made = render(
        LOCKED,
        size("64"),
        &Limits::default(),
        &mut Fonts::default(),
        &passwords,
    );
    assert!(made.is_ok(), "{made:?}");
}

#[test]
fn the_font_files_of_a_folder_are_counted() {
    let dir = std::env::temp_dir().join(format!("exav-thumbnail-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let font = concat!(env!("CARGO_MANIFEST_DIR"), "/fonts/pdf/Tinos-Regular.woff2");
    for name in ["a.woff2", "b.woff2"] {
        std::fs::copy(font, dir.join(name)).unwrap();
    }
    let load = |max| {
        let limits = Limits {
            max_font_files: Some(max),
            ..Limits::default()
        };
        Fonts::load(std::slice::from_ref(&dir), &limits).map(|_| ())
    };
    let (under, at) = (load(1), load(2));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(under.is_err());
    assert!(at.is_ok(), "{at:?}");
}

/// The office examples of the viewer's demo (CC0).
#[cfg(feature = "builtin-fonts")]
#[test]
fn an_office_package_is_drawn() {
    let mut fonts = Fonts::load(&[], &Limits::default()).unwrap();
    for (name, data) in [
        (
            "docx",
            &include_bytes!("../../exav-viewer/demo/examples/files/office/handbook.docx")[..],
        ),
        (
            "xlsx",
            &include_bytes!("../../exav-viewer/demo/examples/files/office/workbook.xlsx")[..],
        ),
        (
            "pptx",
            &include_bytes!("../../exav-viewer/demo/examples/files/office/deck.pptx")[..],
        ),
    ] {
        let made = render(data, size("128"), &Limits::default(), &mut fonts, &[]);
        let made = made.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(made.width.max(made.height), 128, "{name}");
    }
}

/// The `draw` of each format of the registry, which the site shows, against the
/// examples of the viewer's demo. A format drawn for some files only is not
/// checked.
#[cfg(feature = "builtin-fonts")]
#[test]
fn the_registry_says_which_formats_are_drawn() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let json = |path: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(root.join(path)).unwrap()).unwrap()
    };
    let registry = json("formats/registry.json");
    let examples = json("crates/exav-viewer/demo/examples/examples.json");
    let mut fonts = Fonts::load(&[], &Limits::default()).unwrap();
    let mut checked = (0, 0);
    for format in registry["formats"].as_array().unwrap() {
        let draw = &format["draw"];
        if draw.is_string() {
            continue;
        }
        let has = |file: &str| {
            let mut ext = format["ext"].as_array().unwrap().iter();
            ext.any(|e| file.ends_with(e.as_str().unwrap()))
        };
        // Some examples are downloaded, and may not be there.
        let data = examples["examples"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|e| {
                let path = e["path"].as_str().filter(|p| has(p))?;
                std::fs::read(
                    root.join("crates/exav-viewer/demo/examples/files")
                        .join(path),
                )
                .ok()
            });
        let Some(data) = data else { continue };
        let id = format["id"].as_str().unwrap();
        // Not drawn in the builds the registry tells of.
        if cfg!(feature = "jxl") && id == "image-jxl" {
            continue;
        }
        #[cfg(feature = "qr")]
        if cfg!(feature = "text-pdf") || !["pdf", "dwg", "dxf"].contains(&id) {
            let searched = exav_render::qr::wants("", &data.as_slice(), None);
            assert_eq!(searched, draw.as_bool() == Some(true), "{id}: QR codes");
        }
        let made = render(&data, size("64"), &Limits::default(), &mut fonts, &[]);
        if draw.as_bool() == Some(true) {
            assert!(made.is_ok(), "{}: {made:?}", format["id"]);
            checked.0 += 1;
        } else {
            assert_eq!(made.err(), Some(Reason::Unsupported), "{}", format["id"]);
            checked.1 += 1;
        }
    }
    assert!(checked.0 >= 15 && checked.1 >= 15, "{checked:?}");
}

/// An office document is converted within the limits and, with no font, not
/// drawn.
#[test]
fn an_office_document_is_not_drawn_without_a_font() {
    let rtf = br"{\rtf1\ansi Hello\par}";
    let limits = Limits::default();
    assert_eq!(thumb(rtf, "64", &limits), Err(Reason::Unsupported));
    let small = Limits {
        max_bytes: Some(1),
        ..limits
    };
    assert_eq!(thumb(rtf, "64", &small), Err(Reason::TooLarge));
}

/// Once it is open, the package is refused for what it is: with no font nothing
/// draws it.
#[test]
fn an_encrypted_package_opens_with_a_password_given() {
    use exav_unpack::zip_write::{FileOptions, ZipWriter};
    use std::io::Write;

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for name in ["[Content_Types].xml", "word/document.xml"] {
        zip.start_file(name, FileOptions::default()).unwrap();
        zip.write_all(b"<x/>").unwrap();
    }
    let docx = zip.finish().unwrap().into_inner();
    let (info, package) = exav_unpack::encrypt_ooxml(&docx, "secret", true);
    let file = exav_unpack::cfb::build(&[
        ("EncryptionInfo", &info[..]),
        ("EncryptedPackage", &package[..]),
    ]);
    let with = |password: &str| {
        let passwords = [password.to_string()];
        let (limits, mut fonts) = (Limits::default(), Fonts::default());
        render(&file, size("64"), &limits, &mut fonts, &passwords)
    };
    assert_eq!(with("wrong"), Err(Reason::Password));
    assert_eq!(with("secret"), Err(Reason::Unsupported));
}

#[test]
fn what_nothing_draws_is_unsupported() {
    for data in [&b"PK\x03\x04 %PDF-1.7"[..], b"hello there", b""] {
        assert_eq!(
            thumb(data, "64", &Limits::default()),
            Err(Reason::Unsupported),
            "{data:?}"
        );
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/cad/{name}", env!("CARGO_MANIFEST_DIR"));
    let file = std::fs::read(path).unwrap();
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(Cursor::new(file))
        .read_to_end(&mut out)
        .unwrap();
    out
}

#[test]
fn a_dxf_and_a_dwg_draw_their_model_space_at_the_size_of_the_box() {
    for name in ["ascii/R2000/all.dxf.gz", "dwg/R2000/all.dwg.gz"] {
        let (t, rgba) = drawn(&fixture(name), "200x100");
        assert!(t.width == 200 || t.height == 100, "{name}");
        assert!(t.width <= 200 && t.height <= 100, "{name}");
        // Something is drawn on the white.
        assert!(rgba.iter().any(|&v| v < 200), "{name}");
    }
}

#[test]
fn a_drawing_with_what_is_not_drawn_has_gaps() {
    let dxf = |kind: &str| {
        format!(
            "0\nSECTION\n2\nENTITIES\n0\nLINE\n8\n0\n10\n0\n20\n0\n11\n10\n21\n5\n\
             {kind}0\nENDSEC\n0\nEOF\n"
        )
    };
    assert!(!drawn(dxf("").as_bytes(), "64").0.gaps);
    assert!(drawn(dxf("0\nNOSUCHTHING\n8\n0\n").as_bytes(), "64").0.gaps);
}

#[test]
fn a_sixteen_bit_picture_is_averaged_as_an_eight_bit_one() {
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, 2, 1);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Sixteen);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&[0, 0, 0xFF, 0xFF]).unwrap();
    writer.finish().unwrap();
    let Pixels {
        channels, samples, ..
    } = decode(&file, Format::Png, 1 << 20).unwrap();
    assert_eq!(channels, Channels::Luma);
    assert!(matches!(samples, Samples::U16(_)));
    let (_, rgba) = drawn(&file, "1");
    assert_eq!(rgba, [188, 188, 188, 255]);
}
