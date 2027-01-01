//! CRC-16/ARC: the reflected `0xA001` polynomial, zero-initialised. ARC and ZOO
//! members and LHA headers carry it.

const TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u16;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xA001
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// The CRC of `data` following bytes whose CRC is `crc` (0 to start).
pub(crate) fn update(crc: u16, data: &[u8]) -> u16 {
    data.iter()
        .fold(crc, |c, &b| (c >> 8) ^ TABLE[usize::from(c as u8 ^ b)])
}

#[cfg(test)]
mod tests {
    #[test]
    fn matches_the_published_check_value() {
        assert_eq!(super::update(0, b"123456789"), 0xBB3D);
        assert_eq!(super::update(super::update(0, b"1234"), b"56789"), 0xBB3D);
    }
}
