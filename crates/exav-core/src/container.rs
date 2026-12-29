//! Container-metadata signatures (`.cdb`): match a file *inside* a container
//! (zip/7z/tar/cab/mail/...) by the container type and the member's name,
//! sizes, encryption and position, without needing a content signature.
//!
//! Format:
//! `VirusName:ContainerType:ContainerSize:FileNameREGEX:FileSizeInContainer:
//!  FileSizeReal:IsEncrypted:FilePos:Res1:Res2[:MinFL[:MaxFL]]`

use serde::{Deserialize, Serialize};

use crate::filetype::FileType;

/// An inclusive numeric range constraint (`*`/empty = any, `n` = exact,
/// `n-m` = range).
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Range {
    Any,
    Exact(u64),
    Between(u64, u64),
}

impl Range {
    fn parse(s: &str) -> Option<Range> {
        let s = s.trim();
        if s.is_empty() || s == "*" {
            return Some(Range::Any);
        }
        if let Some((a, b)) = s.split_once('-') {
            Some(Range::Between(
                a.trim().parse().ok()?,
                b.trim().parse().ok()?,
            ))
        } else {
            Some(Range::Exact(s.parse().ok()?))
        }
    }
    fn matches(&self, v: u64) -> bool {
        match *self {
            Range::Any => true,
            Range::Exact(x) => v == x,
            Range::Between(a, b) => v >= a && v <= b,
        }
    }
}

/// The container-type constraint.
#[derive(Serialize, Deserialize)]
enum CType {
    Any,
    /// A type we model.
    Is(FileType),
    /// A type exav has no [`FileType`] for: never matches. Only from a stored
    /// database: such a signature is not loaded.
    Unmodeled,
}

impl CType {
    /// `None` for a type exav has no [`FileType`] for.
    fn parse(s: &str) -> Option<CType> {
        Some(match s.trim() {
            "" | "*" | "CL_TYPE_ANY" => CType::Any,
            // Not names ClamAV has.
            "CL_TYPE_OLE2" => CType::Is(FileType::Ole),
            "CL_TYPE_AR" => CType::Is(FileType::Ar),
            t => CType::Is(crate::filetype::cl_type_to_filetype(t)?),
        })
    }
    fn matches(&self, ft: FileType) -> bool {
        match self {
            CType::Any => true,
            CType::Is(t) => *t == ft,
            CType::Unmodeled => false,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct CdbSig {
    name: String,
    /// Whether the signature came from an unofficial (non-`.cvd`) database. The
    /// `.UNOFFICIAL` suffix is applied at report time (compat mode), not baked in.
    #[serde(default)]
    unofficial: bool,
    ctype: CType,
    csize: Range,
    /// The filename regex source; compiled lazily (regexes aren't serializable,
    /// so the database stores the pattern and recompiles on first use).
    name_pat: Option<String>,
    #[serde(skip)]
    name_re: std::sync::OnceLock<Option<regex::bytes::Regex>>,
    size_in: Range,
    size_real: Range,
    encrypted: Option<bool>, // None = `*`
    pos: Range,
}

impl CdbSig {
    fn name_matches(&self, name: &[u8]) -> bool {
        match &self.name_pat {
            None => true,
            Some(p) => {
                let re = self
                    .name_re
                    .get_or_init(|| regex::bytes::Regex::new(p).ok());
                re.as_ref().map(|r| r.is_match(name)).unwrap_or(false)
            }
        }
    }
}

/// Metadata of one container member for `.cdb` matching.
pub struct Member<'a> {
    pub name: &'a str,
    pub size_in_container: u64,
    pub size_real: u64,
    pub encrypted: bool,
    /// 1-based position in the container.
    pub pos: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub struct CdbDb {
    sigs: Vec<CdbSig>,
}

impl CdbDb {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.sigs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sigs.is_empty()
    }

    pub fn extend_from_text(&mut self, text: &str) -> usize {
        self.extend_from_text_prov(text, false)
    }

    /// As [`CdbDb::extend_from_text`], tagging each parsed signature's
    /// `unofficial` provenance. Returns how many lines did not parse.
    pub fn extend_from_text_prov(&mut self, text: &str, unofficial: bool) -> usize {
        let mut skipped = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_cdb(line) {
                Some(mut sig) => {
                    sig.unofficial = unofficial;
                    self.sigs.push(sig);
                }
                None => skipped += 1,
            }
        }
        skipped
    }

    /// Return the first signature that matches the given member of a container
    /// of type `ct`/size `csize`, as `(clean_name, unofficial)`.
    pub fn matches(&self, ct: FileType, csize: u64, m: &Member) -> Option<(String, bool)> {
        self.all_matches(ct, csize, m).next()
    }

    /// Every signature that matches, as [`Self::matches`].
    pub(crate) fn all_matches<'a>(
        &'a self,
        ct: FileType,
        csize: u64,
        m: &'a Member,
    ) -> impl Iterator<Item = (String, bool)> + 'a {
        self.sigs
            .iter()
            .filter(move |s| {
                s.ctype.matches(ct)
                    && s.csize.matches(csize)
                    && s.size_in.matches(m.size_in_container)
                    && s.size_real.matches(m.size_real)
                    && s.pos.matches(m.pos)
                    && s.encrypted.is_none_or(|e| e == m.encrypted)
                    && s.name_matches(m.name.as_bytes())
            })
            .map(|s| (s.name.clone(), s.unofficial))
    }
}

fn parse_cdb(line: &str) -> Option<CdbSig> {
    let f: Vec<&str> = line.split(':').collect();
    // Name + 9 mandatory fields (Res1, Res2 included); MinFL/MaxFL optional.
    if f.len() < 10 {
        return None;
    }
    let name_pat = {
        let r = f[3].trim();
        if r.is_empty() || r == "*" {
            None
        } else {
            // Validate it compiles now (reject a malformed sig at load), but
            // store the source and compile lazily at match time.
            regex::bytes::Regex::new(r).ok()?;
            Some(r.to_string())
        }
    };
    let encrypted = match f[6].trim() {
        "*" | "" => None,
        "1" => Some(true),
        "0" => Some(false),
        _ => return None,
    };
    // Optional engine feature-level window (`…:Res1:Res2:MinFL[:MaxFL]`). Like
    // `.ndb`/`.ldb`, ClamAV loads a `.cdb` sig only when the running flevel is in
    // range; skip out-of-range sigs so a rule targeting a different engine can't
    // fire here. A blank/absent bound is unbounded on that side.
    if !crate::engine::flevel_fields_ok(f.get(10).copied(), f.get(11).copied()) {
        return None;
    }
    Some(CdbSig {
        name: f[0].to_string(),
        unofficial: false,
        ctype: CType::parse(f[1])?,
        csize: Range::parse(f[2])?,
        name_pat,
        name_re: std::sync::OnceLock::new(),
        size_in: Range::parse(f[4])?,
        size_real: Range::parse(f[5])?,
        encrypted,
        pos: Range::parse(f[7])?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdb_flevel_window_filters() {
        // A `.cdb` sig whose engine feature-level window (MinFL:MaxFL) excludes
        // the running flevel must not load: the same gate the pattern engine
        // applies to `.ndb`/`.ldb`. EXAV_FLEVEL is 213.
        let mut db = CdbDb::new();
        // Deprecated window (max 200 < 213): skipped at load.
        db.extend_from_text("Old.Cdb:CL_TYPE_ZIP:*:evil\\.exe:*:*:*:*:0:0:100:200\n");
        // Current window (200..=255 includes 213): loaded.
        db.extend_from_text("Cur.Cdb:CL_TYPE_ZIP:*:evil\\.exe:*:*:*:*:0:0:200:255\n");
        let m = Member {
            name: "evil.exe",
            size_in_container: 10,
            size_real: 10,
            encrypted: false,
            pos: 1,
        };
        assert_eq!(
            db.matches(FileType::Zip, 100, &m).map(|(n, _)| n).as_deref(),
            Some("Cur.Cdb"),
        );
    }

    /// `CL_TYPE_ANY` is any container, and a type exav does not know leaves the
    /// signature out and counted.
    #[test]
    fn the_container_type_is_any_known_or_refused() {
        let mut db = CdbDb::new();
        let text = "Any:CL_TYPE_ANY:*:f:*:*:*:*:*:*\nOffice:CL_TYPE_MSOLE2:*:f:*:*:*:*:*:*\n\
                    Unknown:CL_TYPE_BOGUS:*:f:*:*:*:*:*:*\n";
        assert_eq!(db.extend_from_text(text), 1);
        let m = Member {
            name: "f",
            size_in_container: 1,
            size_real: 1,
            encrypted: false,
            pos: 1,
        };
        let names = |ft| db.all_matches(ft, 1, &m).map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(names(FileType::Zip), ["Any"]);
        assert_eq!(names(FileType::Ole), ["Any", "Office"]);
    }

    #[test]
    fn cdb_matches_zip_member() {
        let mut db = CdbDb::new();
        // Any-size ZIP containing a file named like an invoice .exe, encrypted.
        db.extend_from_text("Test.Cdb:CL_TYPE_ZIP:*:(?i)invoice.*\\.exe:*:*:1:*:*:\n");
        let m = Member {
            name: "Invoice_2024.exe",
            size_in_container: 1000,
            size_real: 4096,
            encrypted: true,
            pos: 1,
        };
        assert_eq!(
            db.matches(FileType::Zip, 5000, &m)
                .map(|(n, _)| n)
                .as_deref(),
            Some("Test.Cdb")
        );
        // Wrong container type -> no match.
        assert!(db.matches(FileType::Tar, 5000, &m).is_none());
        // Not encrypted -> no match (sig requires encrypted=1).
        let m2 = Member {
            encrypted: false,
            ..m_clone(&m)
        };
        assert!(db.matches(FileType::Zip, 5000, &m2).is_none());
    }

    /// The real daily.cvd `Archive.Filetype.DualExtJS` sig (double-extension JS in
    /// a ZIP) must match its member. Its `FilePos` is `1`: ClamAV counts members
    /// from 1, so the first member is position 1 (regression: exav numbered from 0
    /// and missed these).
    #[test]
    fn cdb_dual_extension_js() {
        let mut db = CdbDb::new();
        db.extend_from_text(
            r"Archive.Filetype.DualExtJS-6168221-2:CL_TYPE_ZIP:*:^[^/\\]+\.(doc|xls|ppt|pdf|png|gif|jpeg)\.js$:*:*:*:1:*:",
        );
        let m = Member {
            name: "PurchaseOrder_006231_Shanghuigou_20260605.pdf.js",
            size_in_container: 500,
            size_real: 900,
            encrypted: false,
            pos: 1, // first member, 1-based (ClamAV semantics)
        };
        assert_eq!(
            db.matches(FileType::Zip, 5000, &m).map(|(n, _)| n).as_deref(),
            Some("Archive.Filetype.DualExtJS-6168221-2")
        );
        // A benign single-extension name must NOT match.
        let benign = Member {
            name: "report.pdf",
            ..m_clone(&m)
        };
        assert!(db.matches(FileType::Zip, 5000, &benign).is_none());
    }

    #[test]
    fn cdb_size_and_pos_ranges() {
        let mut db = CdbDb::new();
        db.extend_from_text("R:*:100-200:.*:*:1000-2000:*:2:x:y\n");
        let ok = Member {
            name: "f",
            size_in_container: 50,
            size_real: 1500,
            encrypted: false,
            pos: 2,
        };
        assert_eq!(
            db.matches(FileType::Zip, 150, &ok)
                .map(|(n, _)| n)
                .as_deref(),
            Some("R")
        );
        // container size out of range
        assert!(db.matches(FileType::Zip, 250, &ok).is_none());
        // wrong position
        let bad = Member {
            pos: 3,
            ..m_clone(&ok)
        };
        assert!(db.matches(FileType::Zip, 150, &bad).is_none());
    }

    fn m_clone<'a>(m: &Member<'a>) -> Member<'a> {
        Member {
            name: m.name,
            size_in_container: m.size_in_container,
            size_real: m.size_real,
            encrypted: m.encrypted,
            pos: m.pos,
        }
    }
}
