//! Compressed RTF, the message body Outlook keeps in `PidTagRtfCompressed`,
//! from the public **[MS-OXRTFCP]** specification. Its readers are those of the
//! two containers that carry it: MSG (compound file) and TNEF.

use crate::*;

/// `COMPTYPE` of an LZ77 stream and of one stored as it is (2.1.3.1.1).
const COMPRESSED: u32 = 0x7546_5A4C;
const UNCOMPRESSED: u32 = 0x414C_454D;
const HEADER: usize = 16;
const DICTIONARY: usize = 4096;

/// What the dictionary holds before the first token (2.1.1.1).
const PREBUFFER: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}\
{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes \
New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \
\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

/// The member name of the RTF.
const NAME: &str = "rtf-body.rtf";

/// The RTF of the compressed stream `data`, up to `cap` bytes, and whether it
/// stops there. `None` for a compression type that is not known. A stream cut
/// short gives what its bytes hold.
fn decompress(data: &[u8], cap: u64) -> Option<(Vec<u8>, bool)> {
    let kind = u32::from_le_bytes(*data.get(8..)?.first_chunk::<4>()?);
    let body = data.get(HEADER..)?;
    let cap = crate::bytes::to_usize(cap);
    match kind {
        // All that is there, whatever size the header gives.
        UNCOMPRESSED => Some((body[..cap.min(body.len())].to_vec(), body.len() > cap)),
        COMPRESSED => Some(inflate(body, cap)),
        _ => None,
    }
}

/// The tokens of a compressed stream (2.2): a control byte, then for each of
/// its bits, the lowest first, a literal or a 2-byte reference.
fn inflate(input: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let mut dictionary = [0u8; DICTIONARY];
    dictionary[..PREBUFFER.len()].copy_from_slice(PREBUFFER);
    let mut write = PREBUFFER.len();
    let mut out = Vec::new();
    let mut input = input.iter().copied();
    'stream: while let Some(control) = input.next() {
        for bit in 0..8 {
            let (from, len) = if control & (1 << bit) == 0 {
                let Some(literal) = input.next() else {
                    break 'stream;
                };
                dictionary[write] = literal;
                (write, 1)
            } else {
                let (Some(high), Some(low)) = (input.next(), input.next()) else {
                    break 'stream;
                };
                let reference = u16::from_be_bytes([high, low]);
                let from = usize::from(reference >> 4);
                // A reference to the write position ends the stream.
                if from == write {
                    break 'stream;
                }
                (from, usize::from(reference & 0xF) + 2)
            };
            for k in 0..len {
                if out.len() >= cap {
                    return (out, true);
                }
                let byte = dictionary[(from + k) % DICTIONARY];
                dictionary[write] = byte;
                write = (write + 1) % DICTIONARY;
                out.push(byte);
            }
        }
    }
    (out, false)
}

/// The member for the compressed stream `data`: its RTF, held within the
/// budget. `None` when there is nothing to hand over or to say.
pub(crate) fn member(data: &[u8], budget: &mut Budget) -> Result<Option<Entry>, LimitHit> {
    if data.len() <= HEADER {
        return Ok(None);
    }
    budget.count_entry()?;
    let cap = budget.reserve()?;
    let comp = data.len() as u64;
    let Some((rtf, over)) = decompress(data, cap) else {
        return Ok(Some(Entry::unsupported(
            NAME.to_string(),
            comp,
            false,
            "compressed RTF of a type that is not known",
        )));
    };
    budget.commit(rtf.len() as u64);
    let mut entry = Entry::new(NAME.to_string(), rtf);
    entry.comp_size = comp;
    if over {
        entry.unsupported = Some("compressed RTF exceeds the per-member budget");
        entry = entry.of_kind(crate::tree::ReasonKind::OVER_SIZE);
    }
    Ok(Some(entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first example of MS-OXRTFCP (3.1).
    const EXAMPLE: &[u8] = b"\x2d\x00\x00\x00\x2b\x00\x00\x00LZFu\xf1\xc5\xc7\xa7\
\x03\x00\x0a\x00rcpg125B2\x0a\xf3 hel\x09\x00 bw\x05\xb0ld}\x0a\x80\x0f\xa0";

    #[test]
    fn a_stored_body_is_read_whole_whatever_size_the_header_gives() {
        for size in [0u32, 3, 8, 5000] {
            let stream = [
                &size.to_le_bytes()[..],
                &size.to_le_bytes(),
                &UNCOMPRESSED.to_le_bytes(),
                &[0; 4],
                b"{\\rtf1 }",
            ]
            .concat();
            assert_eq!(
                decompress(&stream, 1000),
                Some((b"{\\rtf1 }".to_vec(), false))
            );
        }
    }

    #[test]
    fn the_example_of_the_specification_is_read() {
        assert_eq!(PREBUFFER.len(), 207);
        let (rtf, over) = decompress(EXAMPLE, 1000).unwrap();
        assert_eq!(rtf, b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n");
        assert!(!over);
        assert_eq!(decompress(EXAMPLE, 10).unwrap(), (rtf[..10].to_vec(), true));
        for n in 0..EXAMPLE.len() {
            let _ = decompress(&EXAMPLE[..n], 1000);
        }
    }
}
