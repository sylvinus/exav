//! `BrotliDecode`, through the `br` reader of `content_coding`.

use super::{Output, Step};
use crate::content_coding::Coding;
use crate::hayro::syntax::object::Dict;
use std::io::Read;

pub(crate) fn decode_bounded(data: &[u8], params: &Dict<'_>, max: usize, predict: bool) -> Step {
    let mut out = Output::bounded(max);
    let damaged = decode_into(data, &mut out);
    Step::predicted(out, data, damaged, params, max, predict)
}

/// Decodes `data`, the predictor left as it is. Returns whether the input is
/// damaged after what was written.
pub(crate) fn decode_into(data: &[u8], out: &mut Output<'_>) -> bool {
    let Some(Ok(mut reader)) = Coding::Br.decoder(Box::new(data)) else {
        return true;
    };
    let mut buffer = [0; 8 << 10];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return false,
            Ok(n) => {
                out.data.extend_from_slice(&buffer[..n]);
                if out.over() {
                    return false;
                }
            }
            Err(_) => return true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::decode_bounded;
    use crate::hayro::syntax::object::{Dict, FromBytes, Stream};

    /// `abc` as an uncompressed meta-block and an empty last one.
    const ABC: &[u8] = &[0x0b, 0x01, 0x80, b'a', b'b', b'c', 0x03];

    #[test]
    fn a_stream_is_decoded_within_the_bound() {
        let step = decode_bounded(ABC, &Dict::default(), 100, true);
        assert_eq!(
            (step.data.as_slice(), step.truncated, step.part_way),
            (&b"abc"[..], false, false)
        );
        let step = decode_bounded(ABC, &Dict::default(), 2, true);
        assert_eq!((step.data.as_slice(), step.truncated), (&b"ab"[..], true));
    }

    #[test]
    fn a_stream_names_the_filter() {
        let mut bytes = b"<< /Filter /BrotliDecode /Length 7 >>\nstream\n".to_vec();
        bytes.extend_from_slice(ABC);
        bytes.extend_from_slice(b"\nendstream");
        let stream = Stream::from_bytes(&bytes).unwrap();
        assert_eq!(stream.decoded_data().unwrap().as_ref(), b"abc");
    }

    #[test]
    fn a_damaged_stream_says_so() {
        let step = decode_bounded(&ABC[..5], &Dict::default(), 100, true);
        assert!(step.part_way || step.failed);
    }
}
