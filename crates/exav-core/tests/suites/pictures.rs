//! The pictures a file stores beside its own are objects of their own: the Exif
//! thumbnail and the second picture of a JPEG, the previews of a camera RAW
//! file, the pages of a TIFF. A signature, and a QR code with `--qr`, reach
//! them, in a file held in memory and in one read where it lies, and not under
//! `--clamav-compat`, since ClamAV opens none of these.

use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader, scan_seekable};
use std::io::Cursor;

/// A JPEG stream: SOI, a comment of `mark`, a frame, a scan, EOI. It has
/// headers and no picture that decodes.
fn marked(mark: &str) -> Vec<u8> {
    let mut d = vec![0xFF, 0xD8, 0xFF, 0xFE];
    d.extend_from_slice(&((mark.len() + 2) as u16).to_be_bytes());
    d.extend_from_slice(mark.as_bytes());
    d.extend_from_slice(&[
        0xFF, 0xC0, 0, 17, 8, 0, 8, 0, 8, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0,
    ]);
    d.extend_from_slice(&[0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0, 0, 1, 2, 3, 0xFF, 0xD9]);
    d
}

/// The signature of a stream made by [`marked`], at the start of the object.
fn signature(mark: &str) -> Scanner {
    let start = &marked(mark)[..4 + 2 + mark.len()];
    let hex: String = start.iter().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.ndb",
        format!("Test.Preview:0:0:{hex}\n").as_bytes(),
        true,
    );
    l.build().unwrap()
}

/// A JPEG segment.
fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut s = vec![0xFF, marker];
    s.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    s.extend_from_slice(body);
    s
}

/// A little-endian directory of `entries` (tag, type, count, value), all
/// inline, chained to the directory at `next`, as it lies at `at`.
fn directory(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
    let mut d = (entries.len() as u16).to_le_bytes().to_vec();
    for &(tag, typ, count, value) in entries {
        d.extend_from_slice(&tag.to_le_bytes());
        d.extend_from_slice(&typ.to_le_bytes());
        d.extend_from_slice(&count.to_le_bytes());
        d.extend_from_slice(&value.to_le_bytes());
    }
    d.extend_from_slice(&next.to_le_bytes());
    d
}

/// A JPEG whose Exif thumbnail is `inner`.
fn jpeg_with_thumbnail(inner: &[u8]) -> Vec<u8> {
    // IFD0 with no entry, chained to IFD1: its JPEG, and the JPEG's length.
    let thumb_at = 8 + 6 + 2 + 2 * 12 + 4;
    let mut tiff = b"II*\0\x08\0\0\0".to_vec();
    tiff.extend_from_slice(&directory(&[], 14));
    tiff.extend_from_slice(&directory(
        &[
            (0x201, 4, 1, thumb_at as u32),
            (0x202, 4, 1, inner.len() as u32),
        ],
        0,
    ));
    assert_eq!(tiff.len(), thumb_at);
    tiff.extend_from_slice(inner);
    let mut d = vec![0xFF, 0xD8];
    d.extend_from_slice(&segment(0xE1, &[b"Exif\0\0".as_slice(), &tiff].concat()));
    d.extend_from_slice(&marked("main")[2..]);
    d
}

/// A JPEG whose multi-picture index names `inner`, which follows the image.
fn jpeg_with_index(inner: &[u8]) -> Vec<u8> {
    let index = |offset: u32| {
        let mut mpf = b"MPF\0II*\0\x08\0\0\0".to_vec();
        mpf.extend_from_slice(&directory(&[(0xB002, 7, 32, 26)], 0));
        for (size, offset) in [(0, 0), (inner.len() as u32, offset)] {
            mpf.extend_from_slice(&0u32.to_le_bytes());
            mpf.extend_from_slice(&size.to_le_bytes());
            mpf.extend_from_slice(&offset.to_le_bytes());
            mpf.extend_from_slice(&[0; 4]);
        }
        segment(0xE2, &mpf)
    };
    let main = marked("main");
    let before = 2 + index(0).len();
    // Offsets count from the header after "MPF\0", which is 8 bytes into the
    // segment.
    let offset = (before + main.len() - 2 - (2 + 8)) as u32;
    let mut d = vec![0xFF, 0xD8];
    d.extend_from_slice(&index(offset));
    d.extend_from_slice(&main[2..]);
    d.extend_from_slice(inner);
    d
}

/// A DNG whose first directory holds the DNG version and a SubIFD that is a
/// JPEG interchange format: `inner`.
fn dng_with_preview(inner: &[u8]) -> Vec<u8> {
    let sub_at = 8 + 2 + 2 * 12 + 4;
    let jpeg_at = sub_at + 2 + 2 * 12 + 4;
    let mut d = b"II*\0\x08\0\0\0".to_vec();
    d.extend_from_slice(&directory(
        &[(0x14A, 4, 1, sub_at as u32), (0xC612, 1, 4, 0x0000_0401)],
        0,
    ));
    d.extend_from_slice(&directory(
        &[
            (0x201, 4, 1, jpeg_at as u32),
            (0x202, 4, 1, inner.len() as u32),
        ],
        0,
    ));
    d.extend_from_slice(inner);
    d
}

/// A Fujifilm RAF: its signature, and the preview.
fn raf_with_preview(inner: &[u8]) -> Vec<u8> {
    let mut d = b"FUJIFILMCCD-RAW 0201FF129502".to_vec();
    d.extend_from_slice(&[0; 100]);
    d.extend_from_slice(inner);
    d.extend_from_slice(&[0; 20]);
    d
}

/// A TIFF of two pages: a pixel, then a `w` by `h` grey image of `strip`.
fn tiff_with_second_page(w: u32, h: u32, strip: &[u8]) -> Vec<u8> {
    let entries = |w: u32, h: u32, strip_at: u32, len: u32| {
        vec![
            (0x100, 4, 1, w),
            (0x101, 4, 1, h),
            (0x102, 3, 1, 8),
            (0x103, 3, 1, 1),
            (0x106, 3, 1, 1),
            (0x111, 4, 1, strip_at),
            (0x115, 3, 1, 1),
            (0x116, 4, 1, h),
            (0x117, 4, 1, len),
        ]
    };
    let first_len = 8 + 2 + 9 * 12 + 4;
    let second_at = first_len + 1;
    let mut d = b"II*\0\x08\0\0\0".to_vec();
    d.extend_from_slice(&directory(
        &entries(1, 1, first_len as u32, 1),
        second_at as u32,
    ));
    d.push(0);
    let second_data = second_at + 2 + 9 * 12 + 4;
    d.extend_from_slice(&directory(
        &entries(w, h, second_data as u32, strip.len() as u32),
        0,
    ));
    d.extend_from_slice(strip);
    d
}

/// The files that store `inner`, a JPEG, as a picture of theirs.
fn carriers(inner: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("the Exif thumbnail of a JPEG", jpeg_with_thumbnail(inner)),
        ("the second picture of a JPEG", jpeg_with_index(inner)),
        ("the preview of a DNG", dng_with_preview(inner)),
        ("the preview of a RAF", raf_with_preview(inner)),
    ]
}

fn options(set: impl FnOnce(&mut ScanOptions)) -> ScanOptions {
    let mut o = ScanOptions::default();
    set(&mut o);
    o
}

/// `file` and nothing, to the length that a cache is read through instead of
/// the file being held, whatever its pictures need.
fn long(file: &[u8]) -> Vec<u8> {
    let mut long = file.to_vec();
    long.resize(file.len() + (1 << 20), 0);
    long
}

/// The verdicts on a file that is held in memory, and on the same read where
/// it lies, through a cache, under a limit on what is held that it is over.
fn verdicts_of_long(db: &Scanner, file: &[u8], base: &ScanOptions) -> Vec<Verdict> {
    let held = analyze(db, file, base).verdict;
    let mut o = base.clone();
    o.limits.max_buffer_bytes = file.len() as u64 / 2;
    let streamed = scan_seekable(db, Cursor::new(file.to_vec()), file.len() as u64, &o)
        .unwrap()
        .verdict;
    vec![held, streamed]
}

/// [`verdicts_of_long`] of the file made long.
fn verdicts(db: &Scanner, file: &[u8], base: &ScanOptions) -> Vec<Verdict> {
    verdicts_of_long(db, &long(file), base)
}

fn found(v: &Verdict) -> bool {
    matches!(v, Verdict::Infected { .. })
}

const MARK: &str = "PICTURE-MARK-0001";

#[test]
fn a_signature_at_the_start_of_a_picture_is_found_in_the_pictures_a_file_stores() {
    let db = signature(MARK);
    let inner = marked(MARK);
    // The control: the signature is of a file that starts as the picture does.
    assert!(found(
        &analyze(&db, &inner, &ScanOptions::default()).verdict
    ));
    for (what, file) in carriers(&inner) {
        // The signature is at the start of the picture, and nowhere in the
        // file that holds it that is the start of the file.
        assert_ne!(&file[..8], &inner[..8], "{what}");
        for v in verdicts(&db, &file, &ScanOptions::default()) {
            assert!(found(&v), "{what}: {v:?}");
        }
        // The picture of another file is not this one.
        let other = carriers(&marked("PICTURE-MARK-0002"))
            .into_iter()
            .find(|c| c.0 == what)
            .unwrap()
            .1;
        for v in verdicts(&db, &other, &ScanOptions::default()) {
            assert_eq!(v, Verdict::Clean, "{what}");
        }
        // ClamAV opens none of these files.
        for v in verdicts(&db, &file, &ScanOptions::clamav_compat()) {
            assert_eq!(v, Verdict::Clean, "{what} under --clamav-compat");
        }
    }
}

/// A picture a file stores in another is found whatever holds that file.
#[test]
fn a_picture_stored_in_a_file_in_an_archive_is_found() {
    use exav_unpack::zip_write::{FileOptions, ZipWriter};
    use std::io::Write;
    let db = signature(MARK);
    for (what, file) in carriers(&marked(MARK)) {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        w.start_file("photo", FileOptions::default()).unwrap();
        w.write_all(&long(&file)).unwrap();
        let zip = w.finish().unwrap().into_inner();
        for v in verdicts_of_long(&db, &zip, &ScanOptions::default()) {
            assert!(found(&v), "{what}: {v:?}");
        }
    }
}

/// The directories of a TIFF are given as TIFF files of their own: the second
/// page is found by what is at the start of that file.
#[test]
fn the_pages_of_a_tiff_after_the_first_are_files_of_their_own() {
    // The start of the page as it is written: the header, the count of entries
    // and the width, which is 7 here and 1 in the first page.
    let start = "49492a00080000000900000104000100000007000000";
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", format!("Test.Page:0:0:{start}\n").as_bytes(), true);
    let db = l.build().unwrap();
    let tiff = tiff_with_second_page(7, 2, &[9; 14]);
    for v in verdicts(&db, &tiff, &ScanOptions::default()) {
        assert!(found(&v), "{v:?}");
    }
    // The first page of a file is the file: no page of it starts so.
    for v in verdicts(
        &db,
        &tiff_with_second_page(1, 1, &[9]),
        &ScanOptions::default(),
    ) {
        assert_eq!(v, Verdict::Clean);
    }
    for v in verdicts(&db, &tiff, &ScanOptions::clamav_compat()) {
        assert_eq!(v, Verdict::Clean);
    }
}

/// A YARA rule is run on a picture as on any object: the string is at the start
/// of the object that holds it, which is not the file.
#[cfg(feature = "yara")]
#[test]
fn a_yara_rule_is_run_on_the_pictures_a_file_stores() {
    let mut l = loader::Builder::new();
    let rule = "rule PictureMark { strings: $m = \"PICTURE-MARK-0001\" condition: $m at 6 }\n";
    l.add_named_bytes("t.yar", rule.as_bytes(), false);
    let db = l.build().unwrap();
    // The comment of the stream starts six bytes in, after the start marker,
    // the comment's own marker and its length.
    assert!(found(
        &analyze(&db, &marked(MARK), &ScanOptions::default()).verdict
    ));
    for (what, file) in carriers(&marked(MARK)) {
        for v in verdicts(&db, &file, &ScanOptions::default()) {
            assert!(found(&v), "{what}: {v:?}");
        }
        for v in verdicts(&db, &file, &ScanOptions::clamav_compat()) {
            assert_eq!(v, Verdict::Clean, "{what} under --clamav-compat");
        }
    }
}

/// A picture is a file like any other besides: an archive after its image is
/// carved out of it and scanned, as it is out of a file that is no picture.
#[test]
fn an_archive_after_a_picture_is_still_carved_out_of_it() {
    use std::io::Write;
    const PAYLOAD: &str = "CARVED-PAYLOAD-MARK-0001";
    let hex: String = PAYLOAD.bytes().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", format!("Test.Carved:0:*:{hex}\n").as_bytes(), true);
    let db = l.build().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(PAYLOAD.as_bytes()).unwrap();
    let gz = gz.finish().unwrap();
    assert!(!gz.windows(PAYLOAD.len()).any(|w| w == PAYLOAD.as_bytes()));
    for (what, mut file) in [
        ("a JPEG", marked("nothing stored")),
        ("a RAF", raf_with_preview(&marked("nothing stored"))),
        ("a TIFF", tiff_with_second_page(2, 2, &[1, 2, 3, 4])),
    ] {
        file.extend_from_slice(&gz);
        for v in verdicts(&db, &file, &ScanOptions::default()) {
            assert!(found(&v), "{what}: {v:?}");
        }
    }
}

/// The pictures are members, so the limit on members counts them.
#[test]
fn the_pictures_of_a_file_are_counted_against_the_member_limit() {
    let db = signature(MARK);
    let file = raf_with_preview(&marked(MARK));
    let o = options(|o| o.limits.max_members = 0);
    let v = analyze(&db, &file, &o).verdict;
    assert!(
        matches!(v, Verdict::LimitsExceeded { .. } | Verdict::Infected { .. }),
        "{v:?}"
    );
    assert!(!matches!(
        analyze(&db, &file, &options(|o| o.limits.max_members = 1)).verdict,
        Verdict::LimitsExceeded { .. }
    ));
}

/// A picture at the depth limit is a limit only when its reader finds a picture
/// in it: one that holds none has nothing left unread.
#[test]
fn a_picture_at_the_depth_limit_is_a_limit_only_when_it_holds_a_picture() {
    let db = signature(MARK);
    let plain = marked("plain");
    let thumbed = jpeg_with_thumbnail(&marked("inner"));
    // (file, depth limit, a limit is said)
    let cases = [
        (&plain, 0, false),
        (&thumbed, 0, true),
        // The thumbnail is at the limit and holds no picture.
        (&thumbed, 1, false),
        (&thumbed, 2, false),
    ];
    for (file, depth, said) in cases {
        let o = options(|o| o.limits.max_recursion = depth);
        for v in verdicts(&db, file, &o) {
            assert_eq!(
                matches!(v, Verdict::LimitsExceeded { .. }),
                said,
                "{} bytes at depth {depth}: {v:?}",
                file.len()
            );
        }
    }
}

#[cfg(feature = "qr")]
mod qr {
    use super::*;

    /// A JPEG of a QR code, 87 pixels square, of the payload below.
    const QR_JPEG: &str = include_str!("pictures_qr.jpeg.hex");

    const PAYLOAD: &str = "http://e.x/1";

    fn qr_jpeg() -> Vec<u8> {
        let hex: String = QR_JPEG.split_whitespace().collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The payload, as text, as a signature of a text view.
    fn text_signature() -> Scanner {
        let hex: String = "e.x/1".bytes().map(|b| format!("{b:02x}")).collect();
        let mut l = loader::Builder::new();
        l.add_named_bytes("t.ndb", format!("Test.Qr:7:*:{hex}\n").as_bytes(), true);
        l.build().unwrap()
    }

    fn qr_grey() -> Vec<u8> {
        let code = qrcode::QrCode::new(PAYLOAD.as_bytes()).unwrap();
        let n = code.width() as u32;
        let colors = code.to_colors();
        let side = (n + 8) * 4;
        let mut out = Vec::new();
        for y in 0..side {
            for x in 0..side {
                let (mx, my) = (x / 4, y / 4);
                let dark = (4..n + 4).contains(&mx)
                    && (4..n + 4).contains(&my)
                    && colors[((my - 4) * n + (mx - 4)) as usize] == qrcode::Color::Dark;
                out.push(if dark { 0 } else { 255 });
            }
        }
        out
    }

    #[test]
    fn a_code_in_a_picture_a_file_stores_is_read() {
        let db = text_signature();
        let side = (qrcode::QrCode::new(PAYLOAD.as_bytes()).unwrap().width() as u32 + 8) * 4;
        let mut files = carriers(&qr_jpeg());
        files.push((
            "the second page of a TIFF",
            tiff_with_second_page(side, side, &qr_grey()),
        ));
        for (what, file) in files {
            let qr = options(|o| o.qr_codes = true);
            for v in verdicts(&db, &file, &qr) {
                assert!(found(&v), "{what}: {v:?}");
            }
            // Only when asked for, and not under --clamav-compat.
            for v in verdicts(&db, &file, &ScanOptions::default()) {
                assert_eq!(v, Verdict::Clean, "{what} without --qr");
            }
            let mut compat = ScanOptions::clamav_compat();
            compat.qr_codes = true;
            for v in verdicts(&db, &file, &compat) {
                assert_eq!(v, Verdict::Clean, "{what} under --clamav-compat");
            }
        }
    }

    /// A camera file is read through its pictures, each once.
    #[test]
    fn a_camera_file_is_not_read_through_its_largest_preview_besides() {
        let db = text_signature();
        let file = dng_with_preview(&qr_jpeg());
        let v = analyze(&db, &file, &options(|o| o.qr_codes = true)).verdict;
        assert!(found(&v), "{v:?}");
        // A picture over the pixel limit is said once, as the member it is.
        let v = analyze(
            &db,
            &file,
            &options(|o| {
                o.qr_codes = true;
                o.max_qr_pixels = Some(100);
            }),
        )
        .verdict;
        assert!(
            matches!(
                v,
                Verdict::LimitsExceeded { .. } | Verdict::Unscannable { .. }
            ),
            "{v:?}"
        );
    }
}
