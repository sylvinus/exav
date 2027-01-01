//! CMS `SignedData` envelopes. The fixtures were made by `openssl cms -sign`
//! (`-nodetach`, then `-stream` for the BER one, then detached) over one line.

use base64::Engine;
use exav_unpack::{Budget, Format, Limits, detect, extract};

const SIGNED: &[u8] = b"the signed content of an envelope\n";
const DER: &[u8] = include_bytes!("../fixtures/p7m/tiny.p7m");
const BER: &[u8] = include_bytes!("../fixtures/p7m/ber.p7m");
const DETACHED: &[u8] = include_bytes!("../fixtures/p7m/detached.p7s");

fn member(envelope: &[u8]) -> Vec<u8> {
    assert_eq!(detect(&envelope), Some(Format::P7m));
    let mut budget = Budget::new(Limits::default());
    let mut members = extract(Format::P7m, &envelope, &mut budget).expect("extracts");
    assert_eq!(members.len(), 1);
    members.remove(0).data
}

#[test]
fn p7m_der_content_is_a_member() {
    assert_eq!(member(DER), SIGNED);
}

/// The member says where it lies in the envelope, when it is there in one
/// piece: a scanner does not read those bytes a second time.
#[test]
fn p7m_content_in_one_piece_says_where_it_lies() {
    let range = |envelope: &[u8]| {
        let mut range = None;
        let mut budget = Budget::new(Limits::default());
        exav_unpack::walk::<()>(Format::P7m, &envelope, &mut budget, &mut |meta, _, _| {
            range = meta.range;
            None
        })
        .expect("walked");
        range
    };
    let at = DER.windows(SIGNED.len()).position(|w| w == SIGNED);
    let at = at.expect("in one piece") as u64;
    assert_eq!(range(DER), Some((at, SIGNED.len() as u64)));
    let text = base64::engine::general_purpose::STANDARD.encode(DER);
    assert_eq!(range(text.as_bytes()), None);
}

#[test]
fn p7m_ber_indefinite_content_is_a_member() {
    assert_eq!(&BER[..2], [0x30, 0x80]);
    assert_eq!(member(BER), SIGNED);
}

#[test]
fn p7m_base64_and_pem_content_is_a_member() {
    for der in [DER, BER] {
        let bare = base64::engine::general_purpose::STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN PKCS7-----\r\n");
        for line in bare.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push_str("\r\n");
        }
        pem.push_str("-----END PKCS7-----\r\n");
        assert_eq!(member(bare.as_bytes()), SIGNED);
        assert_eq!(member(pem.as_bytes()), SIGNED);
    }
}

#[test]
fn p7m_without_its_content_is_not_typed() {
    assert_ne!(detect(&DETACHED), Some(Format::P7m));
}

#[test]
fn p7m_cut_inside_its_content_is_reported() {
    for envelope in [DER, BER] {
        let at = envelope
            .windows(8)
            .position(|w| w == &SIGNED[..8])
            .expect("content");
        let cut = &envelope[..at + 8];
        assert_eq!(detect(&cut), Some(Format::P7m));
        let mut budget = Budget::new(Limits::default());
        extract(Format::P7m, &cut, &mut budget).expect_err("cut short");
        let found = exav_unpack::p7m::content(cut).expect("an envelope");
        assert_eq!(&*found.data, &SIGNED[..8]);
        assert!(!found.complete);
    }
}
