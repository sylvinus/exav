//! Electron's `asar` archive: four little-endian words, a JSON index of the
//! files, then the files stored as they are (electron/asar, MIT).
//!
//! The words are 4, the size of the header that follows them, that size less 4,
//! and the length of the JSON. A file's `offset`, a decimal string, counts from
//! the end of the header.

use serde_json::Value;

use crate::source::ByteSource;
use crate::stream::{self, Region, Visit};
use crate::{Budget, LimitHit};

/// Where the JSON starts.
const INDEX: usize = 16;

/// Whether `head` starts an `asar` archive.
pub(crate) fn is_asar(head: &[u8]) -> bool {
    header(head).is_some() && head[INDEX..].starts_with(b"{\"files\":{")
}

/// The header's size and the length of the JSON in it.
fn header(head: &[u8]) -> Option<(u64, u64)> {
    let word = |at: usize| {
        head.get(at..at + 4)
            .and_then(|b| b.first_chunk::<4>())
            .map(|b| u64::from(u32::from_le_bytes(*b)))
    };
    let (four, size, inner, json) = (word(0)?, word(4)?, word(8)?, word(12)?);
    (four == 4 && inner.checked_add(4) == Some(size) && json.checked_add(8)? <= size)
        .then_some((size, json))
}

/// The files the index lists, each as a member.
pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let corrupt = |why: &str| LimitHit::corrupt(format!("asar: {why}"));
    let Some((size, json)) = header(&src.window(0, INDEX)) else {
        return Ok(None);
    };
    // The parsed index takes several times the memory of its text.
    let most = budget.limits().max_buffer_bytes / 16;
    if json > most {
        return Err(LimitHit::new(format!(
            "asar: its index is {json} bytes, over the {most} a sixteenth of the buffer \
             limit (--max-object-bytes) allows: its files were not read"
        )));
    }
    let len = src.len() as u64;
    let text = usize::try_from(json)
        .ok()
        .map(|n| src.window(INDEX, n))
        .filter(|t| t.len() as u64 == json)
        .ok_or_else(|| corrupt("the index is cut short"))?;
    let index: Value =
        serde_json::from_slice(&text).map_err(|_| corrupt("the index is not readable"))?;
    let data = size + 8;
    let mut members = Vec::new();
    let mut work = vec![(String::new(), &index)];
    // Each path holds the names of the folders above it, which the index has
    // once for all the files in them.
    let mut paths = 0u64;
    let mut over = false;
    // Past the member limit, handing the members over ends the walk.
    'index: while let Some((path, node)) = work.pop()
        && budget.entries_fit(members.len() as u64).is_ok()
    {
        if let Some(files) = node.get("files").and_then(Value::as_object) {
            for (name, child) in files {
                let path = super::vol::join(&path, name);
                paths = paths.saturating_add(path.len() as u64);
                if paths > budget.limits().max_buffer_bytes {
                    over = true;
                    break 'index;
                }
                work.push((path, child));
            }
            continue;
        }
        // A link names another entry of the same archive.
        if node.get("link").is_some() {
            continue;
        }
        if node.get("unpacked").and_then(Value::as_bool) == Some(true) {
            // In the `.unpacked` folder beside the archive: no byte of it
            // is in this one.
            members.push(Region::Elsewhere(path));
            continue;
        }
        let at = node
            .get("offset")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
            .and_then(|o| o.checked_add(data));
        match (at, node.get("size").and_then(Value::as_u64)) {
            (Some(at), Some(n)) if at.checked_add(n).is_some_and(|end| end <= len) => {
                members.push(Region::Member(path, at, n));
            }
            (Some(at), Some(n)) if at < len && n > 0 => {
                members.push(Region::Member(path.clone(), at, len - at));
                members.push(Region::Unwalked(
                    path,
                    "asar: the file is cut short by the end of the archive",
                ));
            }
            _ => members.push(Region::Unwalked(
                path,
                "asar: the index gives no place in the archive for this file",
            )),
        }
    }
    let end = stream::stream_stored_ranges(src, budget, visit, members)?;
    if end.is_none() && over {
        return Err(LimitHit::new(format!(
            "asar: the paths of its files are over the {}-byte buffer limit \
             (--max-object-bytes): the files past it were not read",
            budget.limits().max_buffer_bytes
        )));
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use crate::{Budget, Format, Limits, detect, extract};

    /// An archive of `index` and the files' bytes, as electron's `asar` writes
    /// it.
    fn archive(index: &str, files: &[u8]) -> Vec<u8> {
        let padded = index.len().next_multiple_of(4) as u32;
        let mut out = Vec::new();
        for word in [4, padded + 8, padded + 4, index.len() as u32] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(index.as_bytes());
        out.resize(16 + padded as usize, 0);
        out.extend_from_slice(files);
        out
    }

    #[test]
    fn the_files_of_an_archive_are_its_members() {
        let data = archive(
            r#"{"files":{"a":{"files":{"b.js":{"offset":"5","size":6}}},"c":{"offset":"0","size":5},"gone":{"unpacked":true,"size":1},"l":{"link":"c"},"past":{"offset":"99","size":4}}}"#,
            b"firstsecond",
        );
        assert_eq!(detect(&data), Some(Format::Asar));
        let got = extract(Format::Asar, &data, &mut Budget::new(Limits::default())).unwrap();
        let read: Vec<_> = got
            .iter()
            .map(|e| (e.name.as_str(), &e.data[..], e.unsupported.is_some()))
            .collect();
        assert_eq!(read.len(), 4, "{read:?}");
        for member in [
            ("a/b.js", &b"second"[..], false),
            ("c", b"first", false),
            ("gone", b"", false),
            ("past", b"", true),
        ] {
            assert!(read.contains(&member), "{member:?} of {read:?}");
        }
    }

    /// A file kept beside the archive is listed, and is no gap.
    #[test]
    fn a_file_kept_beside_the_archive_is_listed_and_is_no_gap() {
        let data = archive(
            r#"{"files":{"c":{"offset":"0","size":5},"gone":{"unpacked":true,"size":1}}}"#,
            b"first",
        );
        let mut budget = Budget::new(Limits::default());
        let mut seen = Vec::new();
        crate::walk::<()>(Format::Asar, &data, &mut budget, &mut |meta, _, _| {
            seen.push((meta.name.clone(), meta.elsewhere, meta.unsupported));
            None
        })
        .unwrap();
        seen.sort();
        assert_eq!(
            seen,
            [("c".into(), false, None), ("gone".to_string(), true, None)]
        );
    }

    /// The paths of the files of a folder are bounded in all, as they take the
    /// folder's name each, and so are the files of one folder.
    #[test]
    fn the_paths_and_the_files_of_a_folder_are_bounded() {
        let files: Vec<String> = (0..100)
            .map(|n| format!(r#""f{n}":{{"offset":"0","size":1}}"#))
            .collect();
        let folder = "d".repeat(1000);
        let index = format!(
            r#"{{"files":{{"{folder}":{{"files":{{{}}}}}}}}}"#,
            files.join(",")
        );
        let data = archive(&index, b"x");
        let run = |max_buffer_bytes, max_members| {
            let mut budget = Budget::new(Limits {
                max_buffer_bytes,
                max_members,
                ..Limits::default()
            });
            let mut seen = 0;
            let end = crate::walk::<()>(Format::Asar, &data, &mut budget, &mut |_, _, _| {
                seen += 1;
                None
            });
            (seen, end.map(|_| ()).map_err(|h| h.reason))
        };
        assert_eq!(run(200_000, 1000), (100, Ok(())));
        let (_, end) = run(90_000, 1000);
        assert!(end.unwrap_err().contains("paths of its files"));
        let (seen, end) = run(200_000, 10);
        assert!(end.unwrap_err().contains("file count > 10"));
        assert_eq!(seen, 10);
    }
}
