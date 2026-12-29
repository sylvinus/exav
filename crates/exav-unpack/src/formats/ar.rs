//! Unix `ar` archive extractor (`.a` static libraries, Debian `.deb` packages).
//!
//! `.deb` files are `ar` archives whose members are usually `control.tar.*` and
//! `data.tar.*`; emitting those members lets the engine recurse into them.

use crate::stream::Region;
use crate::*;
use std::io::{Read, Seek, SeekFrom};

const MAGIC: &[u8] = b"!<arch>\n";

/// A header's decimal field as `ar` and `dpkg-deb` read it: leading white space
/// skipped, then the digits, and whatever follows them (spaces, a stray byte)
/// ignored. `None` when there are no digits.
fn parse_decimal(field: &[u8]) -> Option<u64> {
    let digits: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .take_while(u8::is_ascii_digit)
        .collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

/// Walk an `ar` archive, each member streamed from where it lies.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let mut source = crate::source::Reader::new(src);
    let members = stream_offsets(&mut source, budget.limits().max_buffer_bytes)?;
    crate::stream::stream_stored_ranges(src, budget, visit, members)
}

/// Parse member offsets from a seekable source (the reader-based streaming
/// path): walk the 60-byte headers, resolving GNU long names via the `//` string
/// table, and return each *file* member as `(name, data_offset, size)`. Symbol
/// tables are skipped. The string table is bounded by `max_buffer`. Mirrors the
/// boundary logic of [`extract_ar`], but never buffers member data.
pub(crate) fn stream_offsets<R: Read + Seek>(
    source: &mut R,
    max_buffer: u64,
) -> Result<Vec<Region>, LimitHit> {
    let mut magic = [0u8; 8];
    source
        .seek(SeekFrom::Start(0))
        .and_then(|_| source.read_exact(&mut magic))
        .map_err(|e| LimitHit::corrupt(format!("ar: {e}")))?;
    if magic != MAGIC {
        return Err(LimitHit::corrupt("ar: bad magic".to_string()));
    }
    let mut out: Vec<Region> = Vec::new();
    let mut name_table: Vec<u8> = Vec::new();
    let mut names = 0u64;
    let mut pos = MAGIC.len() as u64;
    let len = source
        .seek(SeekFrom::End(0))
        .map_err(|e| LimitHit::corrupt(format!("ar: {e}")))?;
    loop {
        if pos >= len {
            break;
        }
        source
            .seek(SeekFrom::Start(pos))
            .map_err(|e| LimitHit::corrupt(format!("ar: {e}")))?;
        let mut hdr = [0u8; 60];
        let got = source.read(&mut hdr).unwrap_or(0);
        let size = (got == 60 && &hdr[58..60] == b"`\n")
            .then(|| parse_decimal(&hdr[48..58]))
            .flatten();
        let Some(size) = size else {
            // Not a header, with bytes left. `ar` and `dpkg-deb` do not all
            // agree about what a damaged one is, so what is left is scanned as
            // it lies, unless it is only the padding a writer leaves.
            let rest = crate::read_at(source, pos, 4096)?;
            if rest.iter().any(|b| !matches!(b, b'\n' | b' ' | 0)) {
                out.push(Region::Member(
                    format!("<ar-from-{pos}>"),
                    pos,
                    len.saturating_sub(pos),
                ));
            }
            break;
        };
        let body = pos + 60;
        let name = resolve_name(&hdr[0..16], &name_table);
        match name.as_str() {
            "//" => {
                if size > max_buffer {
                    return Err(LimitHit::new(
                        "ar name table exceeds max-buffer".to_string(),
                    ));
                }
                name_table = vec![0u8; size as usize];
                source.seek(SeekFrom::Start(body)).ok();
                source.read_exact(&mut name_table).ok();
            }
            "/" | "/SYM64/" | "__.SYMDEF" => {}
            _ => {
                // Members can share a name of the table.
                names = names.saturating_add(name.len() as u64);
                if names > max_buffer {
                    return Err(LimitHit::new(
                        "ar: the names of the members are longer than --max-object-bytes in all"
                            .to_string(),
                    ));
                }
                out.push(Region::Member(name, body, size));
            }
        }
        pos = body.saturating_add(size).saturating_add(size & 1);
    }
    Ok(out)
}

/// Resolve an `ar` member name, handling GNU (`/N` → string table) and BSD
/// (`#1/N` → name is the first N bytes of the data, not yet stripped here)
/// extended-name conventions. BSD long names are left as-is (best effort).
fn resolve_name(raw: &[u8], name_table: &[u8]) -> String {
    let trimmed = String::from_utf8_lossy(raw);
    let trimmed = trimmed.trim_end();
    if trimmed == "//" || trimmed == "/" {
        return trimmed.to_string();
    }
    // GNU long name: "/<offset>" into the string table.
    if let Some(rest) = trimmed.strip_prefix('/')
        && let Ok(off) = rest.parse::<usize>()
        && off < name_table.len()
    {
        let end = name_table[off..]
            .iter()
            .position(|&b| b == b'/' || b == b'\n')
            .map(|p| off + p)
            .unwrap_or(name_table.len());
        return String::from_utf8_lossy(&name_table[off..end]).into_owned();
    }
    // GNU short name: trailing '/'.
    trimmed.trim_end_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name of the table is held once for each member that has it: past the
    /// buffer limit in all, the list ends as a limit.
    #[test]
    fn members_that_share_a_long_name_are_held_to_the_buffer_limit() {
        let member = |name: &str, data: &[u8]| {
            let mut m = format!("{name:<48}{:<10}`\n", data.len()).into_bytes();
            m.extend_from_slice(data);
            m
        };
        let mut ar = MAGIC.to_vec();
        ar.extend(member("//", &[b'A'; 1000]));
        ar.extend(member("/0", b"xy").repeat(50));
        let list = |max| stream_offsets(&mut std::io::Cursor::new(&ar), max);
        assert_eq!(list(50_000).unwrap().len(), 50);
        assert!(!list(49_999).err().unwrap().is_corrupt());
    }

    #[test]
    fn extracts_two_members() {
        // Build a minimal ar with two members "a.txt" (3 bytes, odd → padded)
        // and "b.bin" (2 bytes).
        let mut ar = Vec::new();
        ar.extend_from_slice(MAGIC);
        let member = |name: &str, data: &[u8], out: &mut Vec<u8>| {
            let mut hdr = [b' '; 60];
            let n = name.as_bytes();
            hdr[..n.len()].copy_from_slice(n);
            let size = format!("{}", data.len());
            hdr[48..48 + size.len()].copy_from_slice(size.as_bytes());
            hdr[58] = b'`';
            hdr[59] = b'\n';
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            if data.len() & 1 == 1 {
                out.push(b'\n'); // pad
            }
        };
        member("a.txt/", b"abc", &mut ar);
        member("b.bin/", b"XY", &mut ar);
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Ar, &ar, &mut budget).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "a.txt");
        assert_eq!(entries[0].data, b"abc");
        assert_eq!(entries[1].name, "b.bin");
        assert_eq!(entries[1].data, b"XY");
    }
}
