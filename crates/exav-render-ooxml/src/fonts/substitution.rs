// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Font policy and the substitution report every render result shares.

use std::borrow::ToOwned;
use std::string::String;
use std::vec::Vec;

/// What a render does when no face resolves for a requested family.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FontPolicy {
    /// Draw with the built-in fallback face and report it.
    #[default]
    Fallback,
    /// Fail when no face resolves for a requested family.
    /// In PPTX, a missing family causes a font error only when no font is
    /// registered. With a registered font, PPTX substitutes a registered face.
    Strict,
}

/// Why a stand-in face was drawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubstitutionReason {
    /// A bundled face with the requested family's metrics.
    MetricCompatible,
    /// A bundled or built-in face of another design.
    Fallback,
}

/// A family a document asked for, the face drawn instead, and the runs affected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FontSubstitution {
    pub requested: String,
    pub used: String,
    pub reason: SubstitutionReason,
    pub runs: u32,
}

/// A family a document references and the scripts its text uses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FontNeed {
    pub family: String,
    pub scripts: Vec<String>,
}

impl FontNeed {
    /// One need per family, matched case-insensitively and sorted, with the scripts of every entry.
    pub fn merge<I, S>(entries: I) -> Vec<FontNeed>
    where
        I: IntoIterator<Item = (String, S)>,
        S: IntoIterator<Item = String>,
    {
        let mut needs: Vec<FontNeed> = Vec::new();
        for (family, scripts) in entries {
            let family = family.trim();
            if family.is_empty() {
                continue;
            }
            let index = needs
                .iter()
                .position(|known| known.family.eq_ignore_ascii_case(family));
            let need = match index {
                Some(index) => &mut needs[index],
                None => {
                    needs.push(FontNeed {
                        family: family.to_owned(),
                        scripts: Vec::new(),
                    });
                    needs.last_mut().expect("just pushed")
                }
            };
            for script in scripts {
                if !need.scripts.contains(&script) {
                    need.scripts.push(script);
                }
            }
        }
        needs.sort_by_cached_key(|need| need.family.to_lowercase());
        needs
    }
}

