//! A ZIP of stored members written header by header, for the suites that need
//! members no writer makes.

/// A ZIP of stored members, each `(name, general-purpose flags, method,
/// content)`. A member with flag 1 is encrypted and no password opens it; one
/// of method 97 cannot be decoded.
pub fn zip(members: &[(&str, u16, u16, &[u8])]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, flags, method, data) in members {
        let at = out.len() as u32;
        // Version needed, flags, method, time, date, CRC-32, both sizes, name
        // and extra lengths: the same in both headers. The CRC-32 is left 0.
        let mut fields = Vec::new();
        for v in [20, *flags, *method, 0, 0, 0, 0] {
            fields.extend_from_slice(&v.to_le_bytes());
        }
        for _ in 0..2 {
            fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&[0, 0]);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&fields);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02\x14\x00");
        central.extend_from_slice(&fields);
        // Comment length, disk, both attributes, offset.
        central.extend_from_slice(&[0; 10]);
        central.extend_from_slice(&at.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let (at, len) = (out.len() as u32, central.len() as u32);
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    for _ in 0..2 {
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}
