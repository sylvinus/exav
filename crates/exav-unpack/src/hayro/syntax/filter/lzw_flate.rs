pub(crate) mod flate {
    use crate::hayro::syntax::filter::{Output, Step};
    use crate::hayro::syntax::object::Dict;
    #[cfg(test)]
    use alloc::vec::Vec;

    /// Decodes with no bound and the predictor undone.
    #[cfg(test)]
    pub(crate) fn decode(data: &[u8], params: &Dict<'_>) -> Option<Vec<u8>> {
        let step = decode_bounded(data, params, usize::MAX, true);
        (!step.failed && !step.predictor_unreadable).then_some(step.data)
    }

    /// Decodes at most `max` bytes. A stream that is damaged gives what came
    /// before the damage; the Adler-32 checksum is not checked. A stream with
    /// nothing readable at its start is read again from its first `0x78` byte,
    /// where a zlib header may begin after stray bytes.
    pub(crate) fn decode_bounded(
        data: &[u8],
        params: &Dict<'_>,
        max: usize,
        predict: bool,
    ) -> Step {
        let mut out = Output::bounded(max);
        let damaged = decode_into(data, &mut out);
        Step::predicted(out, data, damaged, params, max, predict)
    }

    const WINDOW_SIZE: usize = 32 * 1024;

    /// Inflates `data`, the predictor left as it is. Returns whether the input
    /// is damaged after what was written.
    pub(crate) fn decode_into(data: &[u8], out: &mut Output<'_>) -> bool {
        let (mut damaged, written) = inflate(zlib_body(data).unwrap_or(data), out);
        if written == 0
            && let Some(z) = data.iter().skip(1).position(|&b| b == 0x78)
        {
            let rest = &data[z + 1..];
            let (again, written) = inflate(zlib_body(rest).unwrap_or(rest), out);
            if written > 0 {
                damaged = again;
            }
        }
        damaged
    }

    fn zlib_body(data: &[u8]) -> Option<&[u8]> {
        let [cmf, flg, body @ ..] = data else {
            return None;
        };

        ((cmf & 0x0f) == 0x08
            && (u16::from(*cmf) << 8 | u16::from(*flg)).is_multiple_of(31)
            && (flg & 0x20) == 0)
            .then_some(body)
    }

    /// One pass over `data`, through a window of zeros: broken encoders refer
    /// to data before the start. Returns whether it is damaged, and how many
    /// bytes it gave.
    fn inflate(mut data: &[u8], out: &mut Output<'_>) -> (bool, u64) {
        use alloc::boxed::Box;
        use alloc::vec;
        use miniz_oxide::inflate::TINFLStatus;
        use miniz_oxide::inflate::core::{DecompressorOxide, decompress};

        let mut decompressor = Box::<DecompressorOxide>::default();
        let mut window = vec![0; WINDOW_SIZE];
        let mut at = 0;
        let mut written = 0;

        loop {
            let (status, consumed, produced) =
                decompress(&mut decompressor, data, &mut window, at, 0);
            out.data.extend_from_slice(&window[at..at + produced]);
            written += produced as u64;
            at = (at + produced) % WINDOW_SIZE;
            data = data.get(consumed..).unwrap_or_default();

            let over = out.over();
            if status != TINFLStatus::HasMoreOutput || over {
                let damaged = !matches!(
                    status,
                    TINFLStatus::Done
                        | TINFLStatus::FailedCannotMakeProgress
                        | TINFLStatus::HasMoreOutput
                );
                return (damaged, written);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_stream_is_cut_at_the_bound() {
            use std::io::Write;
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            z.write_all(&[b'a'; 40]).unwrap();
            let input = z.finish().unwrap();
            let all = decode_bounded(&input, &Dict::default(), usize::MAX, true);
            assert_eq!(all.data, [b'a'; 40]);
            assert!(!all.truncated);
            let step = decode_bounded(&input, &Dict::default(), 10, true);
            assert!(step.truncated);
            assert_eq!(step.data.len(), 10);
            assert!(!decode_bounded(&input, &Dict::default(), 40, true).truncated);
        }
    }
}

pub(crate) mod lzw {
    use crate::hayro::syntax::bit_reader::BitReader;
    use crate::hayro::syntax::filter::predictor;
    use crate::hayro::syntax::filter::{Output, Step};
    use crate::hayro::syntax::object::Dict;
    use crate::hayro::syntax::object::dict::keys::EARLY_CHANGE;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Decodes with no bound and the predictor undone.
    #[cfg(test)]
    pub(crate) fn decode(data: &[u8], params: &Dict<'_>) -> Option<Vec<u8>> {
        let step = decode_bounded(data, params, usize::MAX, true);
        (!step.failed && !step.predictor_unreadable).then_some(step.data)
    }

    /// Decodes at most `max` bytes. A code that is not in the table ends the
    /// output there, as damage.
    pub(crate) fn decode_bounded(
        data: &[u8],
        params: &Dict<'_>,
        max: usize,
        predict: bool,
    ) -> Step {
        let mut out = Output::bounded(max);
        let damaged = decode_into(data, params, &mut out);
        if out.cut {
            return Step::cut(out.data, max);
        }
        let mut step = Step::with_damage(out.data, data, damaged);
        if predict && !step.data.is_empty() {
            match predictor::apply(core::mem::take(&mut step.data), params) {
                Ok(data) => step.data = data,
                Err(data) => {
                    step.data = data;
                    step.predictor_unreadable = true;
                }
            }
        }
        step
    }

    const CLEAR_TABLE: usize = 256;
    const EOD: usize = 257;
    const MAX_ENTRIES: usize = 4096;
    const INITIAL_SIZE: u16 = 258;

    /// Decodes, the predictor left as it is. Returns whether the input is
    /// damaged after what was written.
    pub(crate) fn decode_into(data: &[u8], params: &Dict<'_>, out: &mut Output<'_>) -> bool {
        let early_change = params
            .get::<u8>(EARLY_CHANGE)
            .map(|e| e != 0)
            .unwrap_or(true);
        let mut table = Table::new(early_change);
        let mut bit_size = table.code_length();
        let mut reader = BitReader::new(data);
        let mut prev = None;

        loop {
            if out.over() {
                return false;
            }
            let next = match reader.read(bit_size) {
                Some(code) => code as usize,
                None => return false,
            };

            match next {
                CLEAR_TABLE => {
                    table.clear();
                    prev = None;
                    bit_size = table.code_length();
                }
                EOD => return false,
                new => {
                    if new > table.size() {
                        return true;
                    }

                    if new < table.size() {
                        let Some(entry) = table.get(new) else {
                            return true;
                        };
                        let first_byte = entry[0];
                        out.data.extend_from_slice(entry);

                        if let Some(prev_code) = prev {
                            table.register(prev_code, first_byte);
                        }
                    } else if new == table.size() && prev.is_some() {
                        let prev_code = prev.unwrap();
                        let Some(prev_entry) = table.get(prev_code) else {
                            return true;
                        };
                        let first_byte = prev_entry[0];

                        let Some(new_entry) = table.register(prev_code, first_byte) else {
                            return true;
                        };
                        out.data.extend_from_slice(new_entry);
                    } else {
                        return true;
                    }

                    bit_size = table.code_length();
                    prev = Some(new);
                }
            }
        }
    }

    struct Table {
        early_change: bool,
        entries: Vec<Option<Vec<u8>>>,
    }

    impl Table {
        fn new(early_change: bool) -> Self {
            let mut entries: Vec<_> = (0..=255).map(|b| Some(vec![b])).collect();

            entries.push(None);
            entries.push(None);

            Self {
                early_change,
                entries,
            }
        }

        fn push(&mut self, entry: Vec<u8>) -> Option<&[u8]> {
            if self.entries.len() >= MAX_ENTRIES {
                None
            } else {
                self.entries.push(Some(entry));
                self.entries.last()?.as_ref().map(|v| &**v)
            }
        }

        fn register(&mut self, prev: usize, new_byte: u8) -> Option<&[u8]> {
            let prev_entry = self.get(prev)?;

            let mut new_entry = Vec::with_capacity(prev_entry.len() + 1);
            new_entry.extend(prev_entry);
            new_entry.push(new_byte);
            self.push(new_entry)
        }

        fn get(&self, index: usize) -> Option<&[u8]> {
            self.entries.get(index)?.as_ref().map(|v| &**v)
        }

        fn clear(&mut self) {
            self.entries.truncate(INITIAL_SIZE as usize);
        }

        fn size(&self) -> usize {
            self.entries.len()
        }

        fn code_length(&self) -> u8 {
            const TEN: usize = 512;
            const ELEVEN: usize = 1024;
            const TWELVE: usize = 2048;

            let adjusted = self.entries.len() + (if self.early_change { 1 } else { 0 });

            if adjusted >= TWELVE {
                12
            } else if adjusted >= ELEVEN {
                11
            } else if adjusted >= TEN {
                10
            } else {
                9
            }
        }
    }
}

#[cfg(test)]
#[rustfmt::skip]
mod tests {
    use crate::hayro::syntax::filter::lzw_flate::{flate, lzw};
    use crate::hayro::syntax::object::Dict;

    #[test]
    fn decode_lzw() {
        let input = [0x80, 0x0B, 0x60, 0x50, 0x22, 0x0C, 0x0C, 0x85, 0x01];
        let decoded = lzw::decode(&input, &Dict::default()).unwrap();

        assert_eq!(decoded, vec![45, 45, 45, 45, 45, 65, 45, 45, 45, 66]);
    }

    #[test]
    fn decode_flate_zlib() {
        let input = [
            0x78, 0x9c, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x7, 0x0, 0x5, 0x8c, 0x1, 0xf5,
        ];

        let decoded = flate::decode(&input, &Dict::default()).unwrap();
        assert_eq!(decoded, b"Hello");
    }

    #[test]
    fn decode_flate() {
        let input = [0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x7, 0x0];

        let decoded = flate::decode(&input, &Dict::default()).unwrap();
        assert_eq!(decoded, b"Hello");
    }
}
