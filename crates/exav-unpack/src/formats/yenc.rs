//! yEnc, the encoding Usenet posts and some mails carry attachments in, from
//! the yEnc 1.3 specification (yenc.org): a `=ybegin` line, for a part of a
//! file a `=ypart` line, the encoded lines, and `=yend`.

use crate::*;

/// What a byte is encoded by adding, and what an escaped one (`=`) by adding
/// besides.
const OFFSET: u8 = 42;
const ESCAPE: u8 = 64;

/// What starts an encoded file or part of one, at the start of a line.
const BEGIN: &[u8] = b"=ybegin ";

/// One encoded file, or one part of it.
struct Block {
    name: String,
    /// Where the part starts in its file, from 1; `None` for a whole file.
    begin: Option<u64>,
    data: Vec<u8>,
}

/// The files the part bodies of one message hold.
#[derive(Default)]
pub(crate) struct Collector {
    blocks: Vec<Block>,
    held: u64,
}

impl Collector {
    /// Decode what `body` holds.
    pub(crate) fn add(&mut self, body: &[u8], budget: &mut Budget) {
        if memchr::memmem::find(body, BEGIN).is_none() {
            return;
        }
        let max = budget.limits.max_buffer_bytes;
        let mut lines = body
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        // The first line of a file that starts before the last one was ended.
        let mut unended = None;
        while let Some(line) = unended.take().or_else(|| lines.next()) {
            let Some(header) = line.strip_prefix(BEGIN) else {
                continue;
            };
            let name = name_of(header);
            let mut begin = None;
            let mut data = Vec::new();
            for line in lines.by_ref() {
                if line.starts_with(b"=yend") {
                    break;
                }
                if line.starts_with(BEGIN) {
                    unended = Some(line);
                    break;
                }
                if let Some(part) = line.strip_prefix(b"=ypart ") {
                    begin = number(part, b"begin=");
                    continue;
                }
                decode(line, &mut data);
            }
            self.held = self.held.saturating_add(data.len() as u64);
            if self.held > max {
                budget.skip(format_args!(
                    "yEnc attachments past --max-object-bytes {max}"
                ));
                return;
            }
            if budget.entries_fit(self.blocks.len() as u64).is_err() {
                let most = budget.limits.max_members;
                budget.skip(format_args!("yEnc attachments past --max-members {most}"));
                return;
            }
            self.blocks.push(Block { name, begin, data });
        }
    }

    /// A member for each file, the parts of one that follow on each other
    /// joined.
    pub(crate) fn finish(mut self, budget: &mut Budget) -> Result<Vec<Entry>, LimitHit> {
        // Whole files first, as they came, then the parts of each file in
        // order.
        self.blocks.sort_by(|a, b| match (a.begin, b.begin) {
            (Some(x), Some(y)) => a.name.cmp(&b.name).then(x.cmp(&y)),
            (x, y) => x.is_some().cmp(&y.is_some()),
        });
        let mut files: Vec<Block> = Vec::new();
        for block in self.blocks {
            match files.last_mut() {
                Some(file)
                    if file.name == block.name
                        && file
                            .begin
                            .and_then(|b| b.checked_add(file.data.len() as u64))
                            .is_some_and(|next| block.begin == Some(next)) =>
                {
                    file.data.extend_from_slice(&block.data);
                }
                _ => files.push(block),
            }
        }
        let mut out = Vec::new();
        for file in files {
            budget.count_entry()?;
            let size = file.data.len() as u64;
            if size > budget.reserve()? {
                out.push(Entry::over_limit(
                    file.name,
                    size,
                    "yEnc attachment exceeds the per-member budget",
                ));
                continue;
            }
            budget.commit(size);
            out.push(Entry::new(file.name, file.data));
        }
        Ok(out)
    }
}

/// The bytes of one encoded line.
fn decode(line: &[u8], out: &mut Vec<u8>) {
    let mut escaped = 0;
    for &c in line {
        if c == b'=' && escaped == 0 {
            escaped = ESCAPE;
            continue;
        }
        out.push(c.wrapping_sub(OFFSET).wrapping_sub(escaped));
        escaped = 0;
    }
}

/// The `name=` of a `=ybegin` line, which is the last field and may hold
/// spaces; without a path.
fn name_of(header: &[u8]) -> String {
    let name = memchr::memmem::find(header, b"name=")
        .map(|i| String::from_utf8_lossy(&header[i + 5..]))
        .unwrap_or_default();
    let name = name.trim().rsplit(['/', '\\']).next().unwrap_or_default();
    match name {
        "" => "ydecoded.bin".to_string(),
        name => name.to_string(),
    }
}

/// The number after `field` in a keyword line.
fn number(line: &[u8], field: &[u8]) -> Option<u64> {
    let from = memchr::memmem::find(line, field)? + field.len();
    let digits = line[from..].iter().take_while(|b| b.is_ascii_digit());
    digits
        .map(|b| u64::from(b - b'0'))
        .try_fold(0u64, |n, d| n.checked_mul(10)?.checked_add(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files of a message are held up to the member limit, and that there
    /// are more is said.
    #[test]
    fn files_past_the_member_limit_are_not_held() {
        let body = b"=ybegin line=64 size=1 name=a.bin\r\nk\r\n=yend size=1\r\n".repeat(50);
        let mut budget = Budget::new(Limits {
            max_members: 10,
            ..Limits::default()
        });
        let mut files = Collector::default();
        files.add(&body, &mut budget);
        assert_eq!(files.blocks.len(), 11);
        assert!(budget.skipped.is_some());
        assert!(files.finish(&mut budget).is_err());
    }
}
