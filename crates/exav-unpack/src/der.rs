//! The ASN.1 reader of Authenticode, X.509 and CMS envelopes. [`read`] and
//! what builds on it take DER (definite lengths, borrowed values); [`header`]
//! also takes BER's indefinite form. No allocation, and every access is
//! bounds-checked.

// ASN.1 universal tags we reference.
pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
/// Context-specific, constructed, tag number `n`: `[n] IMPLICIT/EXPLICIT`.
pub const fn context(n: u8) -> u8 {
    0xA0 | n
}

/// A single tag-length-value triple, borrowing the input.
pub struct Tlv<'a> {
    /// The identifier octet (e.g. [`SEQUENCE`]).
    pub tag: u8,
    /// The value bytes (content), excluding tag and length.
    pub content: &'a [u8],
    /// The full encoding (tag + length + content), used to SHA-1 a certificate's
    /// exact DER for its thumbprint.
    pub full: &'a [u8],
}

/// The identifier and length octets at the front of `input`, as
/// `(tag, length, rest)`. The length is `None` for BER's indefinite form, and
/// may exceed what `rest` holds. Tags are one octet.
pub fn header(input: &[u8]) -> Option<(u8, Option<usize>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&b0, rest) = rest.split_first()?;
    if b0 < 0x80 {
        return Some((tag, Some(b0 as usize), rest)); // short form
    }
    let n = (b0 & 0x7f) as usize;
    if n == 0 {
        return Some((tag, None, rest));
    }
    let (octets, rest) = rest.split_at_checked(n)?;
    let mut len = 0usize;
    for &b in octets {
        len = len.checked_mul(256)?.checked_add(b as usize)?;
    }
    Some((tag, Some(len), rest))
}

/// Read one TLV from the front of `input`, returning `(tlv, remaining)`.
/// `None` on truncation, a malformed length, the indefinite form (not valid
/// DER) or a length written in more than 4 octets.
pub fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (tag, len, after_len) = header(input)?;
    let len = len?;
    let header_len = input.len() - after_len.len();
    if header_len > 6 || len > after_len.len() {
        return None;
    }
    let consumed = header_len + len;
    Some((
        Tlv {
            tag,
            content: &after_len[..len],
            full: &input[..consumed],
        },
        &input[consumed..],
    ))
}

/// The single top-level TLV of a complete DER object (ignoring trailing bytes).
pub fn top(input: &[u8]) -> Option<Tlv<'_>> {
    read(input).map(|(tlv, _)| tlv)
}

/// Iterator over the child TLVs contained in a constructed value's `content`.
/// Stops at the first malformed child (so a truncated tail can't panic).
pub struct Children<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Children<'a> {
    type Item = Tlv<'a>;
    fn next(&mut self) -> Option<Tlv<'a>> {
        let (tlv, rest) = read(self.rest)?;
        self.rest = rest;
        Some(tlv)
    }
}

/// Iterate the children of a constructed TLV's content.
pub fn children(content: &[u8]) -> Children<'_> {
    Children { rest: content }
}

/// Find the first child TLV with tag `tag` inside `content`.
pub fn find(content: &[u8], tag: u8) -> Option<Tlv<'_>> {
    children(content).find(|t| t.tag == tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_form_lengths() {
        // SEQUENCE { INTEGER 1 } short form.
        let seq = [0x30, 0x03, 0x02, 0x01, 0x01];
        let t = top(&seq).unwrap();
        assert_eq!(t.tag, SEQUENCE);
        let int = find(t.content, INTEGER).unwrap();
        assert_eq!(int.content, &[0x01]);

        // Long form length: 0x81 0x80 => 128-byte content.
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend(std::iter::repeat_n(0xAB, 128));
        let t = top(&long).unwrap();
        assert_eq!(t.tag, OCTET_STRING);
        assert_eq!(t.content.len(), 128);
    }

    #[test]
    fn rejects_truncated_and_indefinite() {
        assert!(read(&[0x30, 0x05, 0x00]).is_none()); // claims 5, has 1
        assert!(read(&[0x30, 0x80]).is_none()); // indefinite form
        assert!(read(&[]).is_none());
        assert!(read(&[0x30]).is_none()); // no length
    }

    #[test]
    fn children_stops_cleanly_on_bad_tail() {
        // Two INTEGERs then a truncated third.
        let content = [0x02, 0x01, 0x0A, 0x02, 0x01, 0x0B, 0x02, 0x05];
        let got: Vec<_> = children(&content).map(|t| t.content.to_vec()).collect();
        assert_eq!(got, vec![vec![0x0A], vec![0x0B]]);
    }

    #[test]
    fn full_spans_the_whole_encoding() {
        let seq = [0x30, 0x03, 0x02, 0x01, 0x2A, 0xFF, 0xFF];
        let (t, rest) = read(&seq).unwrap();
        assert_eq!(t.full, &[0x30, 0x03, 0x02, 0x01, 0x2A]);
        assert_eq!(rest, &[0xFF, 0xFF]);
    }
}
