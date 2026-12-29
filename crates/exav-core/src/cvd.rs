//! CVD/CLD signature-container parsing.
//!
//! A `.cvd` is a 512-byte ASCII header followed by a gzip-compressed tar of
//! database files (`*.ndb`, `*.hdb`, `*.hsb`, `*.ldb`, ...). A `.cld` is the
//! same header followed by an uncompressed tar. [`read`] returns the header
//! and the contained files for the loaders to consume.

use crate::unpack::tree::ReasonKind;
use crate::unpack::{self, Budget, Limits};

/// Parsed CVD header fields (colon-separated, first 512 bytes).
#[derive(Debug, Clone)]
pub struct CvdHeader {
    pub build_time: String,
    pub version: u32,
    pub signatures: u32,
    pub functionality_level: u32,
    pub md5: String,
    pub builder: String,
}

/// Parse the 512-byte `ClamAV-VDB:` header.
/// Layout: `ClamAV-VDB:btime:version:sigs:flevel:md5:dsig:builder:stime`.
pub fn parse_header(head: &[u8]) -> Result<CvdHeader, String> {
    if head.len() < 512 || !head.starts_with(b"ClamAV-VDB:") {
        return Err("not a CVD/CLD header".into());
    }
    let text = String::from_utf8_lossy(&head[..512]);
    let fields: Vec<&str> = text.trim_end().split(':').collect();
    if fields.len() < 7 {
        return Err(format!("malformed CVD header ({} fields)", fields.len()));
    }
    Ok(CvdHeader {
        build_time: fields[1].to_string(),
        version: fields[2].trim().parse().unwrap_or(0),
        signatures: fields[3].trim().parse().unwrap_or(0),
        functionality_level: fields[4].trim().parse().unwrap_or(0),
        md5: fields[5].to_string(),
        builder: fields.get(7).unwrap_or(&"").to_string(),
    })
}

/// A database file extracted from a CVD/CLD.
pub struct DbFile {
    pub name: String,
    pub data: Vec<u8>,
}

/// Bounds applied while extracting a CVD/CLD, to contain malformed or
/// hostile containers (the database is attacker-controllable in the threat
/// model).
#[derive(Debug, Clone)]
pub struct CvdLimits {
    /// Cap on the decompressed tar payload.
    pub max_tar_bytes: u64,
    /// Cap on the summed size of all extracted members.
    pub max_total_bytes: u64,
}

impl Default for CvdLimits {
    fn default() -> Self {
        // Generous enough for a real-world main.cvd (its decompressed
        // members total a few hundred MB) while still bounding a hostile or
        // malformed container.
        Self {
            max_tar_bytes: crate::loader::DEFAULT_MAX_DATABASE_BYTES,
            max_total_bytes: crate::loader::DEFAULT_MAX_DATABASE_BYTES,
        }
    }
}

/// Read a CVD/CLD: parse the header and extract the contained db files.
pub fn read(data: &[u8]) -> Result<(CvdHeader, Vec<DbFile>), String> {
    read_with_limits(data, &CvdLimits::default())
}

/// As [`read`], with explicit bounds.
pub fn read_with_limits(
    data: &[u8],
    limits: &CvdLimits,
) -> Result<(CvdHeader, Vec<DbFile>), String> {
    let header = parse_header(data)?;
    let payload = &data[512..];

    // A `.cvd` names the md5 of the bytes after its header. A file cut short by
    // an interrupted download or a full disk, or damaged since, no longer
    // matches, and the decompressor would hand back the part it could read: a
    // database with signatures missing and nothing to say so. (A `.cld`, a tar
    // that updates rewrite in place, does not carry the md5 of its own body.)
    if payload.starts_with(&[0x1f, 0x8b]) {
        let got = md5_hex(payload);
        if !header.md5.trim().eq_ignore_ascii_case(&got) {
            return Err(format!(
                "cvd is damaged or incomplete: its header says md5 {}, its contents are {got}",
                header.md5.trim()
            ));
        }
    }

    // A CVD payload is a gzip-compressed tar; a CLD's is a raw tar. Both are
    // unpacked through exav-unpack's gzip/tar extractors. The signature container
    // is TRUSTED, so the budget only caps total size/count to reject a corrupt or
    // oversized database; the ratio/scan-byte/recursion bomb defenses (for hostile
    // scan input) are disabled.
    let tar_bytes: Vec<u8> = if payload.starts_with(&[0x1f, 0x8b]) {
        let mut budget = cvd_budget(limits.max_tar_bytes);
        unpack::extract(unpack::Format::Gzip, &payload, &mut budget)
            .map_err(|h| not_whole("gunzip", &h.reason, !h.is_corrupt()))?
            .into_iter()
            .next()
            .ok_or_else(|| "cvd: empty gzip payload".to_string())
            .and_then(|e| match e.unsupported {
                Some(why) => Err(not_whole(
                    "gunzip",
                    why,
                    matches!(e.reason_kind, Some(ReasonKind::Limit(_))),
                )),
                None => Ok(e.data),
            })?
    } else {
        if payload.len() as u64 > limits.max_tar_bytes {
            return Err(format!(
                "cvd payload exceeds {} bytes (--max-database-bytes)",
                limits.max_tar_bytes
            ));
        }
        payload.to_vec()
    };

    let mut budget = cvd_budget(limits.max_total_bytes);
    let files = unpack::extract(unpack::Format::Tar, &tar_bytes, &mut budget)
        .map_err(|h| not_whole("tar", &h.reason, !h.is_corrupt()))?
        .into_iter()
        .filter(|e| !e.name.is_empty())
        .map(|e| match e.unsupported {
            Some(why) => Err(not_whole(
                &format!("tar: {}", e.name),
                why,
                matches!(e.reason_kind, Some(ReasonKind::Limit(_))),
            )),
            None => Ok(DbFile {
                name: e.name,
                data: e.data,
            }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((header, files))
}

/// Why the container was not unpacked whole, naming the setting when its size
/// is the reason.
fn not_whole(step: &str, why: &str, too_large: bool) -> String {
    let setting = if too_large {
        " (--max-database-bytes)"
    } else {
        ""
    };
    format!("cvd {step}: {why}{setting}")
}

fn md5_hex(data: &[u8]) -> String {
    use md5::{Digest, Md5};
    crate::hexsig::encode_hex(&Md5::digest(data))
}

/// A permissive [`Budget`] for unpacking the TRUSTED CVD/CLD container: it caps
/// total bytes (so a corrupt or maliciously-oversized database is rejected
/// rather than OOMing the loader) but disables the member count and the ratio /
/// scan-byte / recursion bomb defenses, which exist for hostile *scan* input,
/// not the DB. A member costs at least a tar header of the capped payload.
fn cvd_budget(max_bytes: u64) -> Budget {
    let mut limits = Limits::default();
    limits.max_recursion = 0;
    limits.max_members = u64::MAX;
    limits.max_extracted_bytes = max_bytes;
    limits.max_compression_ratio = u64::MAX;
    limits.max_buffer_bytes = max_bytes;
    limits.max_scanned_bytes = u64::MAX;
    // A database is a gzip'd tar; the caller's scan-time format policy has
    // no bearing on whether its own signatures can be read.
    limits.allowed_formats = None;
    Budget::new(limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn make_cvd() -> Vec<u8> {
        // Build a tiny tar with one .ndb file.
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let content = b"Test.Sig:0:*:deadbeef\n";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(content.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "test.ndb", &content[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let payload = gz.finish().unwrap();

        header_for(&payload, 1234)
    }

    /// A `.cvd` around `payload`: its header names the payload's md5.
    fn header_for(payload: &[u8], sigs: u32) -> Vec<u8> {
        let mut header = format!(
            "ClamAV-VDB:01 Jan 2026 00-00 +0000:58:{sigs}:90:{}:dsig:exav-test:1700000000",
            md5_hex(payload)
        )
        .into_bytes();
        header.resize(512, b' ');
        header.extend_from_slice(payload);
        header
    }

    #[test]
    fn parse_and_extract() {
        let cvd = make_cvd();
        let (hdr, files) = read(&cvd).unwrap();
        assert_eq!(hdr.version, 58);
        assert_eq!(hdr.signatures, 1234);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "test.ndb");
        assert!(files[0].data.starts_with(b"Test.Sig"));
    }

    #[test]
    fn rejects_non_cvd() {
        assert!(read(b"not a cvd").is_err());
    }

    fn cvd_with(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            for (name, content) in members {
                let mut h = tar::Header::new_gnu();
                h.set_size(content.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, name, *content).unwrap();
            }
            b.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let payload = gz.finish().unwrap();
        header_for(&payload, 3)
    }

    // Regression for the per-entry-only budget (review finding C1): the
    // summed member size must be bounded, not just each member.
    #[test]
    fn total_member_budget_enforced() {
        let big = vec![b'A'; 100];
        let cvd = cvd_with(&[("a.ndb", &big), ("b.ndb", &big), ("c.ndb", &big)]);
        let limits = CvdLimits {
            max_total_bytes: 150,
            ..Default::default()
        };
        let why = read_with_limits(&cvd, &limits).err().unwrap();
        assert!(why.contains("--max-database-bytes"), "{why}");
        assert!(read(&cvd).is_ok()); // default limits accept it
    }

    /// A damaged body is not told as a size: no setting would let it load.
    #[test]
    fn a_damaged_body_does_not_name_the_size_setting() {
        let mut body = make_cvd().split_off(512);
        // The reserved block type, first in the deflate stream.
        body[10] = 0b111;
        let e = read(&header_for(&body, 3)).err().unwrap();
        assert!(e.starts_with("cvd "), "{e}");
        assert!(!e.contains("--max-database-bytes"), "{e}");
    }

    // The bytes bound a database, not the number of its members.
    #[test]
    fn a_cvd_of_many_members_is_read_whole() {
        let names: Vec<String> = (0..100_001).map(|i| format!("{i}.ndb")).collect();
        let members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let (_, files) = read(&cvd_with(&members)).unwrap();
        assert_eq!(files.len(), members.len());
    }

    // A database cut short or damaged in place loads fewer signatures without
    // saying so, unless its header's md5 is checked.
    #[test]
    fn a_cvd_cut_short_or_damaged_is_refused() {
        let cvd = make_cvd();
        assert!(read(&cvd).is_ok());
        // Cut inside the compressed payload: the unpacker would still return
        // the files it reached.
        for cut in [cvd.len() - 1, cvd.len() - 20, 512 + 40] {
            let e = read(&cvd[..cut]).err().unwrap_or_default();
            assert!(e.contains("damaged or incomplete"), "cut at {cut}: {e:?}");
        }
        let mut flipped = cvd.clone();
        let at = flipped.len() - 12;
        flipped[at] ^= 1;
        let e = read(&flipped).err().unwrap_or_default();
        assert!(e.contains("damaged or incomplete"), "{e:?}");
    }

    #[test]
    fn the_shipped_header_md5_is_the_md5_of_the_body() {
        // The rule the check relies on, against a real container's layout: the
        // md5 is of everything after the 512-byte header.
        let cvd = make_cvd();
        let hdr = parse_header(&cvd).unwrap();
        assert_eq!(hdr.md5, md5_hex(&cvd[512..]));
    }
}
