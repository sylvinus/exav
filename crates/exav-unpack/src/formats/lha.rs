use super::lha_header;
use super::lzh::{Decoder, Method};
use crate::*;
use std::io::{Read, Seek, SeekFrom};

/// Walk an LHA/LZH archive, each member decoded as it is read. A member with an
/// unsupported compression method is reported, not skipped; directories are
/// ignored.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::stream::{MemberMeta, emit_stream};
    let len = src.len() as u64;
    let mut reader = crate::source::Reader::new(src);
    let mut at = 0u64;
    loop {
        reader
            .seek(SeekFrom::Start(at))
            .map_err(|e| LimitHit::corrupt(format!("lha: {e}")))?;
        let max_held = budget.limits().max_buffer_bytes;
        let header = lha_header::read(&mut reader, len.saturating_sub(at), max_held)?;
        let Some(header) = header else {
            if at == 0 {
                return Err(LimitHit::corrupt(
                    "lha: while parsing LHA header: header not found".into(),
                ));
            }
            break;
        };
        let data = at + header.len;
        at = data.saturating_add(header.compressed_size);
        // A directory holds no data; an entry that says it is one and has some
        // is read as a file.
        if header.is_directory && header.compressed_size == 0 {
            continue;
        }
        budget.count_entry()?;
        let method = Method::from_id(&header.method);
        // Stored bytes are all there, whatever size the header says they have.
        let size = match method {
            Some(Method::Stored) => header.original_size.max(header.compressed_size),
            _ => header.original_size,
        };
        let meta = MemberMeta {
            name: header.name,
            comp_size: header.compressed_size,
            size: Some(size),
            ..MemberMeta::default()
        };
        let visited = match method {
            Some(method) => {
                let mut packed = (&mut reader).take(header.compressed_size);
                let mut content = Decoder::new(method, &mut packed, size);
                emit_stream(&meta, &mut content, budget, visit)?
            }
            None => {
                let meta = MemberMeta {
                    unsupported: Some("unsupported LHA compression method"),
                    reason_kind: Some(crate::tree::ReasonKind::Unsupported),
                    ..meta
                };
                visit(&meta, None, budget)
            }
        };
        if visited.is_some() {
            return Ok(visited);
        }
    }
    Ok(None)
}
