//! Where an archive ends, for the formats whose structure says: what follows
//! it is no part of it.

use exav_unpack::source::Sub;
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
use exav_unpack::{ArchiveLens, ByteSource, archive_len};
use std::io::Write;

fn fixture(rel: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn stored_zip(comment: &str, members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in members {
        z.start_file(name, FileOptions::default().method(Method::Stored))
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.set_comment(comment).unwrap();
    z.finish().unwrap().into_inner()
}

/// Bytes that hold the signatures of every format, and a record that closes a
/// ZIP of nothing at offset 0.
fn after() -> Vec<u8> {
    let mut tail = Vec::new();
    for _ in 0..4000 {
        tail.extend_from_slice(b"PK\x05\x06PK\x03\x04Rar!\x1a\x07\x017z\xBC\xAF\x27\x1CMSCF");
        tail.extend_from_slice(&[0; 20]);
    }
    tail
}

/// The archive's own length, whatever follows it, and nothing when it is cut.
fn ends_where_it_ends(archive: &[u8]) {
    let want = Some(archive.len() as u64);
    assert_eq!(archive_len(&archive.to_vec()), want, "alone");
    let with_tail = [archive, &after()].concat();
    assert_eq!(archive_len(&with_tail), want, "with bytes after it");
    let cut = &archive[..archive.len() - 1];
    assert_eq!(archive_len(&cut.to_vec()), None, "cut short");
}

#[test]
fn a_zip_ends_after_its_end_record_and_comment() {
    ends_where_it_ends(&stored_zip(
        "",
        &[("a.txt", b"first"), ("b.txt", b"second")],
    ));
    ends_where_it_ends(&stored_zip("a comment", &[("a.txt", b"first")]));
}

/// A stored ZIP inside a ZIP has an end record of its own, before the
/// outer's.
#[test]
fn a_zip_ends_at_the_end_record_that_closes_it() {
    let inner = stored_zip("", &[("in.txt", b"inside")]);
    let outer = stored_zip("", &[("a.zip", &inner), ("b.txt", b"after")]);
    assert!(outer.len() > inner.len());
    ends_where_it_ends(&outer);
}

/// A record inside a member, naming where the directory is but not closing
/// it, is passed over.
#[test]
fn a_zip_ends_at_the_record_whose_directory_runs_up_to_it() {
    // One member of 22 bytes with the name `a.txt`: its local header takes 35
    // bytes, so the directory starts at 57.
    let mut fake = b"PK\x05\x06\0\0\0\0\x01\0\x01\0".to_vec();
    fake.extend_from_slice(&10u32.to_le_bytes());
    fake.extend_from_slice(&57u32.to_le_bytes());
    fake.extend_from_slice(&[0, 0]);
    let zip = stored_zip("", &[("a.txt", &fake)]);
    assert_eq!(&zip[57..61], b"PK\x01\x02", "the layout the record names");
    ends_where_it_ends(&zip);
}

#[test]
fn a_zip_that_does_not_start_at_the_data_has_no_known_end() {
    let zip = stored_zip("", &[("a.txt", b"first")]);
    let shifted = [&b"stub"[..], &zip].concat();
    assert_eq!(archive_len(&shifted), None);
    assert_eq!(archive_len(&b"plain text, no archive".to_vec()), None);
}

#[test]
fn a_7z_ends_after_its_header() {
    ends_where_it_ends(&fixture("7z/copy.7z"));
    ends_where_it_ends(&fixture("7z/lzma2_text.7z"));
}

#[test]
fn a_cabinet_ends_at_its_size() {
    ends_where_it_ends(&fixture("cab/mszip_lzx_qtm.cab"));
}

/// A RAR ends after its end-of-archive block.
#[test]
fn a_rar_ends_after_its_end_block() {
    ends_where_it_ends(&fixture("rar5/clean_copy.rar"));
    ends_where_it_ends(&fixture("rar4/solid_empty.rar"));
}

/// Encrypted headers hide the end block: no end is known.
#[test]
fn a_rar_with_encrypted_headers_has_no_known_end() {
    for rel in ["rar5/enc_headers.rar", "rar4/enc_headers.rar"] {
        assert_eq!(archive_len(&fixture(rel)), None, "{rel}");
    }
}

/// The ends of the ZIPs at `starts`, from one pass over `object` window by
/// window, as carving makes it.
fn lens_of(object: &dyn ByteSource, starts: &[u64]) -> ArchiveLens {
    const CHUNK: usize = exav_unpack::source::CHUNK;
    let mut lens = ArchiveLens::default();
    let mut at = 0;
    while at < object.len() {
        let w = object.window(at, CHUNK);
        let owned = if at + w.len() >= object.len() {
            w.len()
        } else {
            w.len() - 3
        };
        for p in (0..owned).filter(|&p| w[p..].starts_with(b"PK\x03\x04")) {
            lens.header(object, at, &w, p);
            if starts.contains(&((at + p) as u64)) {
                lens.add((at + p) as u64);
            }
        }
        lens.records(object, at, &w, owned);
        at += owned;
    }
    lens
}

fn holds_nothing(object: &[u8]) -> bool {
    lens_of(&object, &[100]).holds_nothing(&object, 100)
}

/// A ZIP's magic in other bytes holds nothing, unless a local header the
/// reader takes follows it, its name across the seam of two windows of the
/// pass included, or a directory does, whatever its local headers are.
#[test]
fn a_zip_magic_in_other_bytes_holds_nothing() {
    let mut object: Vec<u8> = (0..3 << 20).map(|i| (i * 7 % 251) as u8 | 0x80).collect();
    object[100..104].copy_from_slice(b"PK\x03\x04");
    assert!(holds_nothing(&object));

    let zip = stored_zip("", &[("a name that runs past the seam.txt", b"member")]);
    let local = &zip[..zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap()];
    let at = 100 + exav_unpack::source::CHUNK - 20;
    let mut with_local = object.clone();
    with_local[at..at + local.len()].copy_from_slice(local);
    assert!(!holds_nothing(&with_local));

    // "Version needed to extract" past any the reader takes, and the same
    // archive with its counts in a ZIP64 record, the end record's all ones.
    for zip64 in [false, true] {
        let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        if zip64 {
            z = z.with_thresholds(1, u64::MAX);
        }
        z.start_file("a.txt", FileOptions::default().method(Method::Stored))
            .unwrap();
        z.write_all(b"member").unwrap();
        let mut unreadable = z.finish().unwrap().into_inner();
        unreadable[4..6].copy_from_slice(&[0xff, 0xff]);
        let appended = [&object[..], &unreadable].concat();
        assert!(!holds_nothing(&appended), "zip64: {zip64}");
    }
}

/// An object that serves its bytes and counts them.
struct Counting {
    data: Vec<u8>,
    served: std::cell::Cell<usize>,
}

impl ByteSource for Counting {
    fn len(&self) -> usize {
        self.data.len()
    }

    fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
        let off = off.min(self.data.len());
        let w = &self.data[off..off.saturating_add(len).min(self.data.len())];
        self.served.set(self.served.get() + w.len());
        std::borrow::Cow::Borrowed(w)
    }

    fn identity(&self) -> (usize, usize) {
        ByteSource::identity(&self.data)
    }
}

/// The archives that start at several offsets of one object end where each
/// would end as an object of its own, whatever the others around it are.
#[test]
fn the_ends_of_several_zips_in_one_object_are_those_each_has_alone() {
    let zip = |name: &str| stored_zip("", &[(name, b"member bytes")]);
    // The first holds a ZIP, whose end record comes before its own.
    let (b, c) = (zip("b.txt"), zip("c.txt"));
    let a = stored_zip("", &[("a.zip", &zip("in.txt"))]);
    let local = &b[..b.windows(4).position(|w| w == b"PK\x01\x02").unwrap()];
    // A stub, three ZIPs one after another, and a local header with no end
    // record, followed by filler that holds none.
    let mut object = b"stub".to_vec();
    let mut starts = Vec::new();
    for part in [&a[..], &b, &c, local] {
        starts.push(object.len() as u64);
        object.extend_from_slice(part);
    }
    object.extend_from_slice(&[b'x'; 5000]);
    let mut lens = lens_of(&object, &starts);
    // Asked in a different order than they lie.
    for &start in starts.iter().rev() {
        let rest = Sub::new(&object, start as usize, object.len());
        assert_eq!(
            lens.len_of(&object, start),
            archive_len(&rest),
            "at {start}"
        );
    }
    assert_eq!(lens.len_of(&object, starts[0]), Some(a.len() as u64));
    assert_eq!(lens.len_of(&object, starts[3]), None);
}

/// Candidates with a local header and no end record do not each read the rest
/// of the object for one: the object is read once for all of them.
#[test]
fn candidates_with_no_end_record_are_looked_at_in_one_pass() {
    let zip = stored_zip("", &[("a.txt", b"member bytes")]);
    let local = &zip[..zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap()];
    let mut data = Vec::new();
    let mut starts = Vec::new();
    for _ in 0..32 {
        starts.push(data.len() as u64);
        data.extend_from_slice(local);
        data.extend(b"abcdefgh \n".iter().cycle().take(256 << 10));
    }
    let object = Counting {
        data,
        served: std::cell::Cell::new(0),
    };
    let mut lens = lens_of(&object, &starts);
    for &start in &starts {
        assert_eq!(lens.len_of(&object, start), None);
    }
    let passes = object.served.get() as f64 / object.data.len() as f64;
    assert!(passes < 2.0, "read {passes:.1} times over");
}
