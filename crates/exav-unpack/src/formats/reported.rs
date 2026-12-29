//! Containers exav recognises but does not open.
//!
//! Recognition alone closes the worst hole. An unrecognised container gets a raw
//! pattern scan over compressed bytes, matches nothing, and comes back **`OK`**;
//! a recognised one reports `UNSCANNABLE` and the operator can see the gap. That
//! is a much cheaper fix than a decoder and it is why the gap list ranks it
//! first.
//!
//! One module rather than one per format: the bodies were identical, and the
//! only thing that differs is the name and the sentence explaining what went
//! unread. Sniffing lives in [`super::sniff`]; this is purely the reporting.
//!
//! # Why these are still here
//!
//! One is blocked on licensing, the others on effort or on a way to check a
//! decoder; that is worth writing down so nobody re-derives the search:
//!
//! * **PST/OST** ([MS-PST]), **ZPAQ**, XFS, btrfs, LVM2, E01, lzop, Apple
//!   Archive, UHARC, FreeArc and the files PyInstaller and .NET single-file
//!   programs carry: not written.
//! * PGP, S/MIME, rights management, LUKS, BitLocker: encrypted for a key
//!   exav does not have.
//! * **lrzip**: the rzip long-range match stream has no published
//!   specification. It is defined only by lrzip's own GPL source, which exav
//!   must not read, and there is no permissively-licensed implementation in any
//!   language. Running the tool as an *oracle* is allowed, but inferring an
//!   exact bitstream from black-box behaviour is not something to attempt and
//!   then claim.
//!
//! InstallShield `ISc(` cabinets are read by `formats/ishield_cab`.
//!
//! An InstallShield setup executable (`IshieldMsi`) is read by
//! `formats/ishield_msi`. It is in this list for a build without the
//! `ishieldmsi` feature, which reports it as it does lrzip.
//!
//! They stay recognised-and-reported, which is the honest answer:
//! `UNSCANNABLE` tells an operator there is a gap, where a decoder that guessed
//! would produce plausible bytes and a confident `OK`.

use crate::source::ByteSource;
use crate::stream::Visit;
use crate::{Budget, Entry, Format, LimitHit, Probe, Sink};

/// What an [`Format::Encrypted`] or [`Format::Unread`] object is: several kinds
/// share the two formats.
pub(crate) struct Told {
    pub(crate) format: Format,
    name: &'static str,
    reason: &'static str,
}

const fn encrypted(name: &'static str, reason: &'static str) -> Option<Told> {
    Some(Told {
        format: Format::Encrypted,
        name,
        reason,
    })
}

const fn unread(name: &'static str, reason: &'static str) -> Option<Told> {
    Some(Told {
        format: Format::Unread,
        name,
        reason,
    })
}

/// A format told by bytes at a fixed place near the start.
pub(crate) fn at_start(p: &Probe) -> Option<Told> {
    let d = p.head;
    // [MS-OXORMMS] 2.1.3.
    if d.starts_with(&[0x76, 0xE8, 0x04, 0x60, 0xC4, 0x11, 0xE3, 0x86]) {
        return encrypted(
            "rpmsg-message",
            "rights-managed message (message.rpmsg): exav cannot decrypt it",
        );
    }
    if d.starts_with(b"LUKS\xba\xbe") && matches!(d.get(6..8), Some([0, 1 | 2])) {
        return encrypted("luks-volume", "LUKS encrypted volume");
    }
    if d.get(3..11) == Some(b"-FVE-FS-") && d.get(510..512) == Some(&[0x55, 0xAA]) {
        return encrypted("bitlocker-volume", "BitLocker encrypted volume");
    }
    // `AEA1`, a profile of three bytes (0 to 5) and the scrypt strength.
    if d.starts_with(b"AEA1") && matches!(d.get(4..8), Some([0..=5, 0, 0, 0..=3])) {
        return encrypted("apple-encrypted-archive", "Apple Encrypted Archive");
    }
    match pgp(d) {
        Pgp::Encrypted => {
            return encrypted(
                "pgp-message",
                "PGP encrypted message: exav cannot decrypt it",
            );
        }
        Pgp::Packed => {
            return unread(
                "pgp-message",
                "PGP signed or compressed message: exav has no decoder, so its content \
                 was not examined",
            );
        }
        Pgp::No => {}
    }
    if d.starts_with(b"UHA") && matches!(d.get(3), Some(1..=9)) {
        return unread(
            "uharc-archive",
            "UHARC archive: exav has no decoder, so its contents were not examined",
        );
    }
    if d.starts_with(b"ArC\x01") {
        return unread(
            "freearc-archive",
            "FreeArc archive: exav has no decoder, so its contents were not examined",
        );
    }
    if d.starts_with(b"\x89LZO\x00\r\n\x1a\n") {
        return unread(
            "lzop-stream",
            "lzop stream: exav has no reader, so its contents were not examined",
        );
    }
    // A header size, then the field that names the entry's type.
    if (d.starts_with(b"AA01") || d.starts_with(b"YAA1")) && d.get(6..10) == Some(b"TYP1") {
        return unread(
            "apple-archive",
            "Apple Archive: exav has no reader, so its contents were not examined",
        );
    }
    if [
        &b"EVF\x09\r\n\xff\x00"[..],
        b"LVF\x09\r\n\xff\x00",
        b"EVF2\r\n\x81\x00",
        b"LEF2\r\n\x81\x00",
    ]
    .iter()
    .any(|m| d.starts_with(m))
    {
        return unread(
            "ewf-image",
            "Expert Witness (E01) disk image: exav has no reader, so its files were not \
             examined",
        );
    }
    if is_xfs(d) {
        return unread(
            "xfs-filesystem",
            "XFS filesystem: exav has no reader, so its files were not examined",
        );
    }
    // The label of an LVM2 physical volume is in one of the first four sectors.
    if (0..4).any(|s| {
        let at = s * 512;
        d.get(at..at + 8) == Some(b"LABELONE") && d.get(at + 24..at + 32) == Some(b"LVM2 001")
    }) {
        return unread(
            "lvm-volume",
            "LVM2 physical volume: exav has no reader, so its logical volumes were not \
             examined",
        );
    }
    None
}

/// The superblock of an XFS filesystem: its magic, a block size and a sector
/// size that the format allows.
fn is_xfs(d: &[u8]) -> bool {
    let block = d
        .get(4..8)
        .and_then(|b| b.first_chunk::<4>())
        .map(|b| u32::from_be_bytes(*b));
    let sector = d
        .get(102..104)
        .and_then(|b| b.first_chunk::<2>())
        .map(|b| u16::from_be_bytes(*b));
    d.starts_with(b"XFSB")
        && block.is_some_and(|b| b.is_power_of_two() && (512..=65536).contains(&b))
        && sector.is_some_and(|s| s.is_power_of_two() && (512..=32768).contains(&s))
}

/// A btrfs filesystem, whose superblock is 64 KiB in.
pub(crate) fn btrfs(p: &Probe) -> Option<Told> {
    if p.head.get(0x1_0040..0x1_0048) != Some(b"_BHRfS_M") {
        return None;
    }
    unread(
        "btrfs-filesystem",
        "btrfs filesystem: exav has no reader, so its files were not examined",
    )
}

/// The data a PyInstaller or .NET single-file program carries with it.
pub(crate) fn bundle(p: &Probe) -> Option<Told> {
    let d = p.head;
    if !(d.starts_with(b"MZ") || d.starts_with(b"\x7fELF")) {
        return None;
    }
    if is_pyinstaller(p) {
        return unread(
            "pyinstaller-payload",
            "PyInstaller program: exav has no reader for the files it carries, so they \
             were not examined",
        );
    }
    if is_dotnet_bundle(p) {
        return unread(
            "dotnet-bundle",
            ".NET single-file program: exav has no reader for the files it carries, so \
             they were not examined as files of their own",
        );
    }
    None
}

/// Any of the three, in the order detection asks them.
pub(crate) fn classify(p: &Probe) -> Option<Told> {
    at_start(p).or_else(|| bundle(p)).or_else(|| btrfs(p))
}

/// The cookie that ends the archive a PyInstaller program appends: the magic,
/// the archive's length, the offset and length of its table of contents, the
/// Python version and the library's name (88 bytes). It is at the end of the
/// file, before a code signature or the section headers of an ELF.
fn is_pyinstaller(p: &Probe) -> bool {
    const MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    const COOKIE: usize = 88;
    let from = p.len.saturating_sub(64 * 1024);
    let tail = p.window(from, p.len - from);
    memchr::memmem::rfind_iter(&tail, MAGIC).any(|i| {
        let at = from + i;
        let field = |n: usize| {
            tail.get(i + 8 + 4 * n..i + 12 + 4 * n)
                .and_then(|b| b.first_chunk::<4>())
                .map(|b| u32::from_be_bytes(*b) as usize)
        };
        let (Some(len), Some(toc), Some(toc_len), Some(python)) =
            (field(0), field(1), field(2), field(3))
        else {
            return false;
        };
        (COOKIE..=at.saturating_add(COOKIE)).contains(&len)
            && toc < len
            && toc_len <= len - toc
            && (20..=400).contains(&python)
    })
}

/// The marker a .NET host holds: the offset of the bundle's manifest, zero in a
/// program that carries none, then the SHA-256 of `.net core bundle`
/// (dotnet/runtime, `bundle_marker.c`). The manifest starts with the major and
/// minor version and the number of files.
fn is_dotnet_bundle(p: &Probe) -> bool {
    const SIGNATURE: [u8; 32] = [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0,
        0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3,
        0x6a, 0xae,
    ];
    // The host is followed by the files, and keeps the marker in its data,
    // which the single-file host has some megabytes in.
    const BEFORE_END: usize = 4 << 20;
    let held = |bytes: &[u8]| {
        memchr::memmem::find_iter(bytes, &SIGNATURE).any(|i| {
            let Some(offset) = i
                .checked_sub(8)
                .and_then(|at| bytes.get(at..i))
                .and_then(|b| b.first_chunk::<8>())
                .map(|b| u64::from_le_bytes(*b))
            else {
                return false;
            };
            let Ok(offset) = usize::try_from(offset) else {
                return false;
            };
            // An offset of 0 fails below: the file starts `MZ` or `7F ELF`.
            if offset >= p.len.saturating_sub(12) {
                return false;
            }
            let h = p.window(offset, 12);
            let word = |at: usize| {
                h.get(at..at + 4)
                    .and_then(|b| b.first_chunk::<4>())
                    .map(|b| u32::from_le_bytes(*b))
            };
            matches!(word(0), Some(1 | 2 | 6))
                && word(4) == Some(0)
                && word(8).is_some_and(|n| (1..=100_000).contains(&n))
        })
    };
    if held(p.head) {
        return true;
    }
    let window = |at: usize, n: usize| p.window(at, n);
    crate::after_image(&window, p.len, 0)
        .map(|(end, _)| end)
        .or_else(|| crate::elf::image_end(&window, p.len, crate::DETECT_HEAD))
        // The files come after the image; the head was searched above.
        .filter(|&end| end > p.head.len() && end < p.len)
        .is_some_and(|end| {
            let from = end
                .saturating_sub(BEFORE_END)
                .max(p.head.len().saturating_sub(8 + SIGNATURE.len()));
            held(&p.window(from, end - from))
        })
}

/// What the first packets of a PGP message make of it (RFC 9580).
enum Pgp {
    /// Session keys, then encrypted data.
    Encrypted,
    /// Compressed, or signed in one pass: the content is in the packets and
    /// is not read.
    Packed,
    No,
}

/// A PGP message, as armored text or in binary.
fn pgp(d: &[u8]) -> Pgp {
    let text = d.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(d);
    let text = &text[..text.len().min(4096)];
    match text
        .trim_ascii_start()
        .strip_prefix(b"-----BEGIN PGP MESSAGE-----")
    {
        Some(body) => armored(body),
        None => packets(d),
    }
}

/// The armored form: header lines, an empty line, then base64 on lines of its
/// own. The first packet's tag says what the message is.
fn armored(body: &[u8]) -> Pgp {
    let line = body
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .find(|l| !l.is_empty() && !l.contains(&b':'));
    // A line of base64, not of words.
    let Some(line) = line.filter(|l| {
        l.len() >= 4
            && l.iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    }) else {
        return Pgp::No;
    };
    let six = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let (Some(high), Some(low)) = (six(line[0]), six(line[1])) else {
        return Pgp::No;
    };
    match packet(&[(high << 2) | (low >> 4), 0, 0, 0, 0, 0]).map(|(tag, ..)| tag) {
        Some(1 | 3 | 9 | 18 | 20) => Pgp::Encrypted,
        Some(2 | 4 | 8 | 11) => Pgp::Packed,
        _ => Pgp::No,
    }
}

/// A packet header: its tag, the length of the header and that of the body,
/// `None` when the header does not give it.
fn packet(d: &[u8]) -> Option<(u8, usize, Option<usize>)> {
    let first = *d.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let be = |at: usize, n: usize| {
        d.get(at..at + n)
            .map(|b| b.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x)))
    };
    if first & 0x40 == 0 {
        let (header, len) = match first & 3 {
            0 => (2, be(1, 1)),
            1 => (3, be(1, 2)),
            2 => (5, be(1, 4)),
            _ => return Some((first >> 2 & 0x0F, 1, None)),
        };
        return Some((first >> 2 & 0x0F, header, Some(len?)));
    }
    let tag = first & 0x3F;
    Some(match *d.get(1)? {
        n @ 0..=191 => (tag, 2, Some(usize::from(n))),
        n @ 192..=223 => {
            let low = usize::from(*d.get(2)?);
            (tag, 3, Some(((usize::from(n) - 192) << 8) + low + 192))
        }
        255 => (tag, 6, Some(be(2, 4)?)),
        _ => (tag, 2, None),
    })
}

/// The binary form: session keys (tags 1 and 3), then encrypted data (9, 18,
/// 20). Two bytes tell little, so the keys must be of a known shape and the
/// data must follow them.
fn packets(d: &[u8]) -> Pgp {
    let mut rest = d;
    for keys in 0..64 {
        let Some((tag, header, len)) = packet(rest) else {
            return Pgp::No;
        };
        let body = rest.get(header..).unwrap_or(&[]);
        match tag {
            // Version 3: a key ID of 8 bytes, then the public key algorithm.
            1 if (body.first() == Some(&3)
                && matches!(body.get(9), Some(1 | 2 | 16 | 18 | 20 | 25 | 26)))
                || body.first() == Some(&6) => {}
            3 if matches!(body.first(), Some(4..=6)) => {}
            9 | 18 | 20 if keys > 0 => return Pgp::Encrypted,
            _ => return Pgp::No,
        }
        let Some(next) = len.and_then(|len| body.get(len..)) else {
            return Pgp::No;
        };
        rest = next;
    }
    Pgp::No
}

/// How a recognised-but-unopened container reports: the member name and why its
/// contents went unread.
fn report_of(fmt: Format) -> Option<(&'static str, &'static str)> {
    Some(match fmt {
        Format::IshieldMsi => (
            "ishield-msi",
            "InstallShield MSI installer: this build has no unpacker for it, so its \
             embedded database and payload were not examined",
        ),
        Format::Lrzip => (
            "lrzip-stream",
            "lrzip stream: exav has no decoder, so its contents were not examined",
        ),
        Format::Pst => (
            "outlook-data-file",
            "Outlook data file (PST or OST): exav has no reader, so its messages and \
             attachments were not examined",
        ),
        Format::Zpaq => (
            "zpaq-stream",
            "ZPAQ stream: exav has no decoder, so its contents were not examined",
        ),
        _ => return None,
    })
}

/// The report of a format told from its header, which is all that is read: an
/// Outlook data file is often larger than what is held in memory.
pub(crate) fn walk(
    fmt: Format,
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let size = src.len() as u64;
    if matches!(fmt, Format::Encrypted | Format::Unread) {
        let head = src.window(0, crate::DETECT_HEAD);
        let Some(told) = classify(&Probe::of(src, &head)).filter(|t| t.format == fmt) else {
            return Ok(None);
        };
        budget.count_entry()?;
        let e = Entry::unsupported(
            told.name.to_string(),
            size,
            fmt == Format::Encrypted,
            told.reason,
        );
        return crate::stream::emit_entry(e, budget, visit);
    }
    let head = src.window(0, HEADER);
    let stopped = extract_reported(fmt, &head, budget, &mut |mut e: Entry, budget| {
        e.comp_size = size;
        crate::stream::emit_entry(e, budget, visit).transpose()
    })?;
    stopped.transpose()
}

/// What of the file the sniff of a format read from its header looks at.
const HEADER: usize = 64;

/// Emit the one report for a recognised-but-unopened container.
///
/// Returns `Ok(None)` when `fmt` is not one of these or the bytes do not
/// actually sniff as it: the caller must not be able to conjure a report for a
/// file that is not the thing.
pub(crate) fn extract_reported(
    fmt: Format,
    data: &[u8],
    budget: &mut Budget,
    visit: Sink,
) -> crate::Extracted {
    let Some((name, reason)) = report_of(fmt) else {
        return Ok(None);
    };
    if !super::sniff::is(data, fmt) {
        return Ok(None);
    }
    budget.count_entry()?;
    Ok(visit(
        Entry::unsupported(name.to_string(), data.len() as u64, false, reason),
        budget,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    /// One sample per format, shaped so [`super::super::sniff`] claims it.
    fn samples() -> Vec<(Format, Vec<u8>)> {
        let mut v: Vec<(Format, Vec<u8>)> =
            vec![(Format::Lrzip, b"LRZI\x00\x06rest of the stream".to_vec())];
        // A format this module lists is one exav recognises and does not decode.
        // ext, ZOO, AppleSingle and InstallShield cabinets are decoded
        // (formats/ext.rs, formats/zoo.rs, formats/applesingle.rs,
        // formats/ishield_cab.rs) and so belong nowhere near here;
        // `a_format_this_module_does_not_speak_for_is_declined` is what keeps
        // the list honest.
        // InstallShield MSI: the `InstallShield\0` tag, then a fixed 292-byte
        // gap, the `06` record marker, eight bytes of anything, and the trailing
        // marker (see `super::sniff`).
        let mut msi = b"InstallShield\0".to_vec();
        msi.extend(std::iter::repeat_n(0u8, 292));
        msi.extend([0x06, 0, 0, 0, 0, 0, 0, 0]);
        msi.extend([0xAA; 8]);
        msi.extend([0, 0, 0, 0, 1]);
        v.push((Format::IshieldMsi, msi));
        // A Unicode PST's header, as far as its version ([MS-PST] 2.2.2.6).
        v.push((
            Format::Pst,
            b"!BDN\0\0\0\0SM\x17\x00\x13\x00\x01\x01".to_vec(),
        ));
        // ZPAQ blocks of level 1 and 2, the second behind the locator tag.
        v.push((Format::Zpaq, b"zPQ\x01\x01rest of the block".to_vec()));
        v
    }

    /// The headers are checked past their magic, the second ZPAQ layout is
    /// known, and each is told and reported from its header alone, whatever
    /// its size.
    #[test]
    fn a_pst_or_zpaq_is_told_by_its_header_and_reported_at_any_size() {
        let tagged = b"7kSt\xa0\x31\x83\xd3\x8c\xb2\x28\xb0\xd3zPQ\x02\x01";
        for (blob, want) in [
            (&sample_for(Format::Pst)[..], Some(Format::Pst)),
            (&tagged[..], Some(Format::Zpaq)),
            (&b"zPQ\x03\x01 not a level"[..], None),
            (&b"!BDN is a word here"[..], None),
        ] {
            let mut blob = blob.to_vec();
            blob.resize(4096, 0);
            assert_eq!(crate::detect(&blob), want, "{blob:?}");
            let Some(fmt) = want else { continue };
            let limits = Limits {
                max_buffer_bytes: 1024,
                ..Limits::default()
            };
            let mut reasons = Vec::new();
            // Read from a source that holds none of it in memory.
            let source =
                crate::source::BlockCache::with_sizes(std::io::Cursor::new(blob), 512, 1024)
                    .unwrap();
            crate::walk(fmt, &source, &mut Budget::new(limits), &mut |meta, _, _| {
                reasons.push((meta.unsupported.is_some(), meta.comp_size));
                None::<()>
            })
            .unwrap();
            assert_eq!(reasons, [(true, 4096)], "{fmt:?}");
        }
    }

    fn members(fmt: Format, blob: &[u8]) -> Vec<Entry> {
        let mut b = Budget::new(Limits::default());
        let mut seen = Vec::new();
        let _ = extract_reported(fmt, blob, &mut b, &mut |e: Entry, _: &mut Budget| {
            seen.push(e);
            None
        });
        seen
    }

    #[test]
    fn every_recognised_container_reports_exactly_once() {
        for (fmt, blob) in samples() {
            let seen = members(fmt, &blob);
            assert_eq!(seen.len(), 1, "{fmt:?}: expected one report, got {seen:?}");
            assert!(
                seen[0].unsupported.is_some(),
                "{fmt:?} must surface as unscannable, not pass as clean"
            );
            assert!(
                seen[0].data.is_empty(),
                "{fmt:?}: no content may be invented"
            );
        }
    }

    /// The sample for one format, looked up rather than indexed: a positional
    /// index silently tests the wrong format the moment the list is reordered.
    fn sample_for(fmt: Format) -> Vec<u8> {
        samples()
            .into_iter()
            .find(|(f, _)| *f == fmt)
            .unwrap_or_else(|| panic!("no sample for {fmt:?}"))
            .1
    }

    #[test]
    fn none_of_them_is_reported_as_encrypted() {
        for fmt in [Format::Lrzip, Format::IshieldMsi, Format::Pst, Format::Zpaq] {
            let seen = members(fmt, &sample_for(fmt));
            assert!(
                !seen[0].encrypted,
                "{fmt:?} is not encrypted; reporting it as password-protected \
                 would send the user looking for a password that does not exist"
            );
        }
    }

    #[test]
    fn bytes_that_are_not_the_format_produce_nothing() {
        // Otherwise a caller passing the wrong `fmt` would manufacture a report
        // for an ordinary file, which is its own kind of lie.
        for (fmt, _) in samples() {
            let seen = members(fmt, b"just some ordinary text, not a container");
            assert!(seen.is_empty(), "{fmt:?} claimed a plain text file");
        }
    }

    #[test]
    fn a_format_this_module_does_not_speak_for_is_declined() {
        let seen = members(Format::Zip, b"PK\x03\x04whatever");
        assert!(seen.is_empty());
        // EGG is decoded (formats/egg.rs), so it is not reported here.
        let seen = members(Format::Egg, b"EGGA\x01\x00padding");
        assert!(seen.is_empty());
        let seen = members(
            Format::AppleSingle,
            &[&[0x00u8, 0x05, 0x16, 0x00][..], &[0; 32]].concat(),
        );
        assert!(seen.is_empty());
        let seen = members(Format::IshieldCab, &[b"ISc(".as_slice(), &[0; 64]].concat());
        assert!(seen.is_empty());
        // CryptFF is decoded (formats/cryptff.rs).
        let mut cryptff = vec![0xB6u8, 0xB9, 0xAC, 0xAE, 0xFE, 0xFF, 0xFF, 0xFF];
        cryptff.extend([0; 16]);
        let seen = members(Format::CryptFf, &cryptff);
        assert!(seen.is_empty());
    }
}
