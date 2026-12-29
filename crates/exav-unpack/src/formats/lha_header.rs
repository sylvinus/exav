//! LHA member headers, levels 0 to 3, read as the `delharc` crate
//! (MIT OR Apache-2.0, copyright Rafal Michalski) reads them: the same checks,
//! the same names.
//!
//! Sizes a header declares are checked against the bytes there are before any
//! are taken, and what is kept of a header is bounded by the caller.

use super::crc16;
use crate::LimitHit;
use std::io::Read;

/// What `walk` needs of a member's header.
#[derive(Debug)]
pub(crate) struct Header {
    pub(crate) method: [u8; 5],
    /// The member's path, `/` separated, bytes outside ASCII as `%xx`.
    pub(crate) name: String,
    pub(crate) is_directory: bool,
    pub(crate) compressed_size: u64,
    pub(crate) original_size: u64,
    /// The header's own length: the member's data starts after it.
    pub(crate) len: u64,
}

fn bad(why: &str) -> LimitHit {
    LimitHit::corrupt(format!("lha: while parsing LHA header: {why}"))
}

/// The bytes of a header as they are taken, with the running length, CRC and
/// byte sum the levels check.
struct Parser<'a> {
    src: &'a mut dyn Read,
    /// The bytes the source still has.
    available: u64,
    max_held: u64,
    len: u64,
    crc: u16,
    sum: u8,
}

impl Parser<'_> {
    /// The next `n` bytes, neither summed nor in the CRC.
    fn take(&mut self, n: u64) -> Result<Vec<u8>, LimitHit> {
        if n > self.available {
            return Err(bad("truncated"));
        }
        if n > self.max_held {
            return Err(LimitHit::new("lha: header exceeds max-buffer".to_string()));
        }
        let mut buf = vec![0; n as usize];
        self.src
            .read_exact(&mut buf)
            .map_err(|e| bad(&e.to_string()))?;
        self.available -= n;
        self.len += n;
        Ok(buf)
    }

    fn count(&mut self, data: &[u8]) {
        self.crc = crc16::update(self.crc, data);
        self.sum = data.iter().fold(self.sum, |s, &b| s.wrapping_add(b));
    }

    fn bytes(&mut self, n: u64) -> Result<Vec<u8>, LimitHit> {
        let buf = self.take(n)?;
        self.count(&buf);
        Ok(buf)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], LimitHit> {
        let buf = self.bytes(N as u64)?;
        Ok(std::array::from_fn(|i| buf[i]))
    }

    fn u8(&mut self) -> Result<u8, LimitHit> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, LimitHit> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, LimitHit> {
        Ok(u32::from_le_bytes(self.array()?))
    }
}

/// The operating systems whose ids change how a name is read.
const AMIGA: u8 = b'A';
const GENERIC: u8 = 0;

/// The ids `delharc` knows; a name's layout depends on none but the two above.
const OS_IDS: &[u8] = b"\0MwWU2mAaJCFRT9K3HX ";

fn is_separator(b: u8) -> bool {
    matches!(b, b'/' | b'\\')
}

/// A name's bytes as text: printable ASCII as it is, the rest as `%xx`, a
/// separator as `_`. An Amiga name ends at a zero byte.
fn push_text(out: &mut String, data: &[u8], stop_at_nil: bool) {
    for &b in data {
        match b {
            0 if stop_at_nil => break,
            0x00..=0x1f | 0x7f..=0xff => {
                out.push('%');
                for digit in [b >> 4, b & 0x0f] {
                    out.push(char::from(b"0123456789abcdef"[usize::from(digit)]));
                }
            }
            _ if std::path::is_separator(char::from(b)) => out.push('_'),
            _ => out.push(char::from(b)),
        }
    }
}

/// Add the components of `data` to `path`, without the empty, `.` and `..`
/// ones.
fn push_path(path: &mut String, data: &[u8]) {
    for part in data.split(|&b| b == 0xff || is_separator(b)) {
        if !matches!(part, b"" | b"." | b"..") {
            if !path.is_empty() {
                path.push('/');
            }
            push_text(path, part, false);
        }
    }
}

/// Read the header that starts the next `available` bytes of `src`, or `None`
/// at the end of the archive. `max_held` bounds what is kept of it in memory.
pub(crate) fn read(
    src: &mut dyn Read,
    available: u64,
    max_held: u64,
) -> Result<Option<Header>, LimitHit> {
    if available == 0 {
        return Ok(None);
    }
    let mut p = Parser {
        src,
        available,
        max_held,
        len: 0,
        crc: 0,
        sum: 0,
    };
    let header_len = p.u8()?;
    if header_len == 0 {
        return Ok(None);
    }
    let checksum = p.u8()?;
    p.sum = 0;

    let method: [u8; 5] = p.array()?;
    let mut compressed_size = u64::from(p.u32()?);
    let mut original_size = u64::from(p.u32()?);
    let _time = p.u32()?;
    let _attributes = p.u8()?;
    let level = p.u8()?;
    if level > 3 {
        return Err(bad("unknown header level"));
    }

    let mut filename = Vec::new();
    if level < 2 {
        let n = u64::from(p.u8()?);
        if u64::from(header_len) < p.len + n {
            return Err(bad("size validation failed"));
        }
        filename = p.bytes(n)?;
    }
    let _file_crc = p.u16()?;
    let mut os = GENERIC;
    if level > 0 {
        os = p.u8()?;
    }
    let mut extended_area = Vec::new();
    if level < 2 {
        // A level 0 header ends before the length of an extended header.
        let before = if level == 0 { p.len - 2 } else { p.len };
        let n = u64::from(header_len)
            .checked_sub(before)
            .ok_or_else(|| bad("size validation failed"))?;
        extended_area = p.bytes(n)?;
    }

    // The total of a level 2 or 3 header, and the size of its first extended
    // header.
    let (mut total, mut next) = (0u64, 0u64);
    match level {
        1 => next = u64::from(p.u16()?),
        2 => {
            total = u64::from(u16::from_le_bytes([header_len, checksum]));
            next = u64::from(p.u16()?);
        }
        3 => {
            total = u64::from(p.u32()?);
            next = u64::from(p.u32()?);
            if header_len != 4 || checksum != 0 {
                return Err(bad("level 3 signature mismatch"));
            }
        }
        _ => {}
    }
    if level < 2 {
        if checksum != p.sum {
            return Err(bad("wrapping checksum mismatch"));
        }
    } else if total.saturating_sub(next) < p.len {
        return Err(bad("long size validation failed"));
    }

    let width: usize = if level == 3 { 4 } else { 2 };
    let mut extra_total = 0u64;
    let mut header_crc = None;
    // The last file name header, and the path headers joined.
    let mut long_name = String::new();
    let mut path = String::new();
    let (mut names_a_file, mut names_a_dir) = (false, false);
    while next != 0 {
        if total != 0 {
            if total.saturating_sub(next) < p.len - 2 {
                return Err(bad("long size validation failed"));
            }
        } else if compressed_size < extra_total + next {
            return Err(bad("skip size validation failed"));
        }
        let mut header = p.take(next)?;
        extra_total += next;
        let Some(end) = header.len().checked_sub(width).filter(|&e| e > 0) else {
            return Err(bad("not enough bytes in the extended header"));
        };
        next = header[end..]
            .iter()
            .rev()
            .fold(0, |n, &b| n << 8 | u64::from(b));
        let (id, data) = (header[0], &header[1..end]);
        match id {
            0x00 => {
                if header_crc.is_some() {
                    return Err(bad("duplicate CRC-16 header found"));
                }
                if let Some(&[low, high]) = data.first_chunk::<2>() {
                    header_crc = Some(u16::from_le_bytes([low, high]));
                    header[1..3].fill(0);
                }
            }
            0x01 => {
                long_name.clear();
                push_text(&mut long_name, data, os == AMIGA);
                names_a_file |= !data.is_empty();
            }
            0x02 => {
                push_path(&mut path, data);
                names_a_dir |= !data.is_empty();
                if path.len() as u64 > max_held {
                    return Err(LimitHit::new("lha: header exceeds max-buffer".to_string()));
                }
            }
            0x42 if level >= 2 && data.len() >= 16 => {
                let size = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| data[at + i]));
                compressed_size = size(0);
                original_size = size(8);
            }
            _ => {}
        }
        p.crc = crc16::update(p.crc, &header);
    }
    if total != 0 && total != p.len {
        if level == 2 && total - 1 == p.len {
            p.u8()?;
        } else if level != 2 || total != p.len.wrapping_sub(2) {
            return Err(bad("long size validation failed"));
        }
    }
    if header_crc.is_some_and(|c| c != p.crc) {
        return Err(bad("CRC-16 checksum mismatch"));
    }
    if level == 1 {
        compressed_size = compressed_size
            .checked_sub(extra_total)
            .ok_or_else(|| bad("skip size validation failed"))?;
    }

    // A level 0 header carries the system in the area after the file CRC,
    // where only the Unix-like ones matter to a name.
    if level == 0 {
        os = match extended_area.first() {
            Some(&b @ (b'U' | b'9' | b'K')) if !method.starts_with(b"-pm") => b,
            _ => GENERIC,
        };
    }
    let known_os = OS_IDS.contains(&os);
    let is_directory = &method == b"-lhd-"
        || (&method == b"-lh0-"
            && original_size == 0
            && !names_a_file
            && match filename.last() {
                Some(&b) => is_separator(b),
                None => names_a_dir,
            });

    let name = if !long_name.is_empty() {
        if !path.is_empty() {
            path.push('/');
        }
        path + &long_name
    } else if filename.is_empty() {
        if !path.is_empty() {
            path.push('/');
        }
        path
    } else {
        // An Amiga or a plain level 0 name is followed by a comment.
        let mut field = &filename[..];
        if known_os && (os == AMIGA || (level == 0 && os == GENERIC)) {
            field = field.split(|&b| b == 0).next().unwrap_or(field);
        }
        push_path(&mut path, field);
        if !path.is_empty() && field.last().is_some_and(|&b| is_separator(b)) {
            path.push('/');
        }
        path
    };

    Ok(Some(Header {
        method,
        name,
        is_directory,
        compressed_size,
        original_size,
        len: p.len,
    }))
}
