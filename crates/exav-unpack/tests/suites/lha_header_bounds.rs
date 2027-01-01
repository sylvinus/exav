//! An LHA header's declared lengths are not trusted: no more of a header is
//! taken than the archive holds, nor kept than the peak buffer limit allows.

use exav_unpack::{Budget, Format, Limits, extract};

/// A 143-byte archive whose level-3 header states a total of 0xFFFFFFDF, which
/// cannot be true of a file this size.
///
/// The assertion is that extraction *fails*, not merely that it returns: a
/// reader that quietly yielded nothing would leave the scan free to call the
/// file clean, which is the outcome this whole layer exists to prevent.
#[test]
fn a_header_larger_than_the_archive_is_rejected() {
    let data = include_bytes!("../fixtures/lha_delharc_oom.lha");
    let mut budget = Budget::new(Limits::default());
    let err = extract(Format::Lha, data, &mut budget)
        .expect_err("a header declaring 4 GiB in a 143-byte file must be refused");
    assert!(
        err.is_corrupt(),
        "a header that cannot be true is malformed input, not a budget stop: {}",
        err.reason
    );
}

/// What is kept of a header is held in memory, so it is bounded by the peak
/// buffer limit: past it, the walk ends on a limit, not on damage.
#[test]
fn a_header_past_the_buffer_limit_is_a_limit_stop() {
    let name = [b'n'; 2000];
    // Level 2: total size, method, sizes, time, attribute, level, CRC, system,
    // and one file name header closed by a zero size.
    let mut data = (26 + name.len() as u16 + 3).to_le_bytes().to_vec();
    data.extend_from_slice(b"-lh0-");
    data.extend_from_slice(&[0; 12]);
    data.extend_from_slice(&[0x20, 2, 0, 0, b'U']);
    data.extend_from_slice(&(name.len() as u16 + 3).to_le_bytes());
    data.push(0x01);
    data.extend_from_slice(&name);
    data.extend_from_slice(&[0, 0]);
    data.push(0); // end of archive

    let entries = extract(Format::Lha, &data, &mut Budget::new(Limits::default())).unwrap();
    assert_eq!(entries[0].name.len(), name.len());

    let mut limits = Limits::default();
    limits.max_buffer_bytes = 1000;
    let err = extract(Format::Lha, &data, &mut Budget::new(limits))
        .expect_err("a header larger than the buffer limit must not be kept");
    assert!(!err.is_corrupt(), "{}", err.reason);
}

/// A level-0 member of `method` holding `body`, as the format lays it out.
fn level0_member(method: &[u8; 5], name: &[u8], body: &[u8]) -> Vec<u8> {
    let mut h = method.to_vec();
    h.extend_from_slice(&(body.len() as u32).to_le_bytes()); // compressed size
    h.extend_from_slice(&(body.len() as u32).to_le_bytes()); // original size
    h.extend_from_slice(&[0; 4]); // time
    h.extend_from_slice(&[0x20, 0]); // attributes, level
    h.push(name.len() as u8);
    h.extend_from_slice(name);
    h.extend_from_slice(&[0, 0]); // file CRC-16
    let sum = h.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    let mut out = vec![h.len() as u8, sum];
    out.extend_from_slice(&h);
    out.extend_from_slice(body);
    out.push(0); // end of archive
    out
}

/// The bytes of a stored member are those the archive holds, whatever size the
/// header gives, and an entry that says it is a directory is read when it has
/// data.
#[test]
fn a_stored_member_is_read_whole_whatever_its_header_says() {
    for (name, size) in [(&b"a.txt"[..], 0u32), (b"a.txt", 3), (b"dir\\", 0)] {
        let mut data = level0_member(b"-lh0-", name, b"payload");
        data[11..15].copy_from_slice(&size.to_le_bytes());
        let end = 2 + usize::from(data[0]);
        data[1] = data[2..end].iter().fold(0u8, |s, b| s.wrapping_add(*b));
        let entries = extract(Format::Lha, &data, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(entries.len(), 1, "{size}: {entries:?}");
        assert_eq!(entries[0].data, b"payload", "{size}: {entries:?}");
    }
    let data = level0_member(b"-lhd-", b"dir\\", b"payload");
    let entries = extract(Format::Lha, &data, &mut Budget::new(Limits::default())).unwrap();
    assert!(entries[0].unsupported.is_some(), "{entries:?}");
    let data = level0_member(b"-lhd-", b"dir\\", b"");
    let entries = extract(Format::Lha, &data, &mut Budget::new(Limits::default())).unwrap();
    assert!(entries.is_empty(), "{entries:?}");
}

/// A member of a method no decoder reads is reported as a method not decoded,
/// not as damage, and the walk reaches the end of the archive.
#[test]
fn an_unknown_method_is_reported_as_unsupported() {
    use exav_unpack::tree::ReasonKind;
    let data = level0_member(b"-lhz-", b"a.txt", b"payload");
    let entries = extract(Format::Lha, &data, &mut Budget::new(Limits::default())).unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].name, "a.txt");
    assert!(entries[0].data.is_empty(), "{entries:?}");
    assert_eq!(
        entries[0].unsupported,
        Some("unsupported LHA compression method")
    );
    assert_eq!(entries[0].reason_kind, Some(ReasonKind::Unsupported));
}
