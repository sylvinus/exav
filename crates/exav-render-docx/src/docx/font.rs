// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#[cfg(any(any(), all(), any()))]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::PoisonError;

#[cfg(any(all(), any()))]
use exav_render_ooxml::fonts::{FontPolicy, FontSubstitution, SubstitutionReason};
#[cfg(any(all(), any()))]
use crate::docx_layout::display_list::{DisplayList, Primitive};
#[cfg(any(any(), all(), any()))]
use crate::docx_layout::measure_blocks::FontRequirement;
use exav_render_ooxml::ooxml_text::FontStore;

use crate::docx::{Document, Error, Result};

#[derive(Default)]
pub(crate) struct FontRegistry {
    pub(crate) store: FontStore,
    pub(crate) chains: HashMap<String, Vec<exav_render_ooxml::ooxml_text::FontId>>,
    #[cfg(all())]
    pub(crate) glyphs: crate::docx_raster::GlyphCache,
    embedded: HashMap<String, usize>,
    application: HashMap<String, usize>,
    #[cfg(any(all(), any()))]
    substituted: HashMap<String, Substituted>,
    #[cfg(any())]
    resolved: HashSet<(String, Vec<String>)>,
    #[cfg(any())]
    views: HashMap<(exav_render_ooxml::ooxml_text::FontId, String), exav_render_ooxml::ooxml_text::FontId>,
    /// Faces each chain key draws its family with: the family's embedded and
    /// application faces and the face the font manager resolves it to.
    #[cfg(any())]
    own: HashSet<(String, exav_render_ooxml::ooxml_text::FontId)>,
    registrations: usize,
}

/// The stand-in a chain key draws instead of the family it names.
#[cfg(any(all(), any()))]
#[derive(Clone)]
pub(crate) struct Substituted {
    requested: String,
    used: String,
    reason: SubstitutionReason,
}

#[cfg(any(all(), any()))]
pub(crate) type BackstopFonts = HashMap<String, (exav_render_ooxml::ooxml_text::FontId, Substituted)>;

impl FontRegistry {
    fn register(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: &[u8],
        priority: u8,
    ) -> Result<u32> {
        if family.trim().is_empty() {
            return Err(Error::Font("font family is empty".into()));
        }
        self.register_keyed(chain_key(family, bold, italic), bytes, priority)
    }

    /// Registers `bytes` into the chain under `key`, ahead of bundled faces for
    /// embedded (`0`) and application (`1`) priorities.
    fn register_keyed(&mut self, key: String, bytes: &[u8], priority: u8) -> Result<u32> {
        let id = self.register_bytes(bytes)?;
        Ok(self.insert(key, id, priority))
    }

    fn register_bytes(&mut self, bytes: &[u8]) -> Result<exav_render_ooxml::ooxml_text::FontId> {
        if bytes.len() > 32 * 1024 * 1024 {
            return Err(Error::ResourceLimit("font exceeds 33554432 bytes".into()));
        }
        if self.registrations >= 4_096 {
            return Err(Error::ResourceLimit(
                "more than 4096 font registrations".into(),
            ));
        }
        if self.store.face_count() >= 256 && self.store.find_face(bytes).is_none() {
            return Err(Error::ResourceLimit("more than 256 font faces".into()));
        }
        self.store
            .register_slice(bytes)
            .map_err(|error| Error::Font(error.to_string()))
    }

    fn insert(&mut self, key: String, id: exav_render_ooxml::ooxml_text::FontId, priority: u8) -> u32 {
        #[cfg(any())]
        if priority < 2 {
            self.own.insert((key.clone(), id));
        }
        let chain = self.chains.entry(key.clone()).or_default();
        if priority == 2 && chain.contains(&id) {
            return id.to_u32();
        }
        let embedded = *self.embedded.get(&key).unwrap_or(&0);
        let application = *self.application.get(&key).unwrap_or(&0);
        match priority {
            0 => {
                chain.insert(embedded, id);
                *self.embedded.entry(key).or_default() += 1;
            }
            1 => {
                chain.insert(embedded + application, id);
                *self.application.entry(key).or_default() += 1;
            }
            _ => chain.push(id),
        }
        self.registrations += 1;
        id.to_u32()
    }

    #[cfg(all())]
    pub(crate) fn backstop(
        &self,
        needs: &[FontRequirement],
        policy: FontPolicy,
        aliases: &mut BackstopFonts,
    ) {
        if policy == FontPolicy::Strict {
            return;
        }
        for need in needs {
            let family = if need.family.trim().is_empty() {
                DEFAULT_LAYOUT_FAMILY
            } else {
                need.family.as_str()
            };
            if family.eq_ignore_ascii_case(exav_render_ooxml::ooxml_text::BASE_LATIN_FAMILY) {
                continue;
            }
            let key = chain_key(family, need.bold, need.italic);
            if self.chains.get(&key).is_some_and(|chain| !chain.is_empty()) {
                continue;
            }
            aliases.entry(key).or_insert_with(|| {
                (
                    exav_render_ooxml::ooxml_text::FontId::base_latin(need.bold, need.italic),
                    Substituted {
                        requested: family.trim().to_owned(),
                        used: exav_render_ooxml::ooxml_text::BASE_LATIN_FAMILY.to_owned(),
                        reason: SubstitutionReason::Fallback,
                    },
                )
            });
        }
    }

    /// The stand-ins behind `runs`, the text runs per chain key, unless a caller supplied the family.
    #[cfg(any(all(), any()))]
    pub(crate) fn substitutions(
        &self,
        runs: &BTreeMap<String, u32>,
        aliases: &BackstopFonts,
    ) -> Vec<FontSubstitution> {
        let mut merged: BTreeMap<(String, String), FontSubstitution> = BTreeMap::new();
        for (key, runs) in runs {
            let supplied = self.embedded.get(key).copied().unwrap_or(0)
                + self.application.get(key).copied().unwrap_or(0);
            let stand_in = aliases
                .get(key)
                .map(|(_, stand_in)| stand_in)
                .or_else(|| self.substituted.get(key));
            let Some(stand_in) = stand_in.filter(|_| supplied == 0) else {
                continue;
            };
            merged
                .entry((stand_in.requested.to_lowercase(), stand_in.used.clone()))
                .and_modify(|entry| entry.runs = entry.runs.saturating_add(*runs))
                .or_insert_with(|| FontSubstitution {
                    requested: stand_in.requested.clone(),
                    used: stand_in.used.clone(),
                    reason: stand_in.reason,
                    runs: *runs,
                });
        }
        merged.into_values().collect()
    }

}

/// The family layout measures a run with when it names none.
#[cfg(any(any(), all()))]
const DEFAULT_LAYOUT_FAMILY: &str = "Times New Roman";

fn chain_key(family: &str, bold: bool, italic: bool) -> String {
    format!(
        "{}|{}|{}",
        family.trim().to_lowercase(),
        u8::from(bold),
        u8::from(italic)
    )
}

impl Document {
    /// Draws what a run's own faces lack from the face `id`, which
    /// [`Self::register_font`] returned.
    pub fn register_glyph_fallback(&mut self, bold: bool, italic: bool, id: u32) {
        self.fonts
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .store
            .add_glyph_fallback(bold, italic, exav_render_ooxml::ooxml_text::FontId::from_u32(id));
    }

    pub fn register_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: &[u8],
    ) -> Result<u32> {
        self.fonts
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .register(family, bold, italic, bytes, 1)
    }

    pub(crate) fn load_embedded_fonts(&mut self) -> Result<()> {
        let part = |path: &str| {
            self.original_parts
                .iter()
                .find(|(name, _)| name == path)
                .map(|(_, bytes)| bytes.as_slice())
        };
        let fonts = exav_render_ooxml::fonts::embedded_font_definitions(
            "word/fontTable.xml",
            part("word/fontTable.xml").unwrap_or_default(),
            part("word/_rels/fontTable.xml.rels").unwrap_or_default(),
            part,
        );
        for font in fonts {
            match self
                .fonts
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .register(&font.family, font.bold, font.italic, &font.data, 0)
            {
                Ok(_) | Err(Error::Font(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Resolves, or backstops, the fonts `page` draws. With `count_runs`, returns the
    /// stand-ins of the page's own text runs, read under the same lock.
    #[cfg(any(all(), any()))]
    pub(crate) fn prepare_display_fonts(
        &self,
        fonts: &mut FontRegistry,
        display: &DisplayList,
        page: usize,
        policy: FontPolicy,
        count_runs: bool,
        aliases: &mut BackstopFonts,
    ) -> Result<Vec<FontSubstitution>> {
        let Some(page) = display.pages.get(page) else {
            return Ok(Vec::new());
        };
        let mut groups: Vec<&[Primitive]> = vec![&page.primitives];
        groups.extend(
            [&page.header, &page.footer]
                .into_iter()
                .flatten()
                .map(|parts| parts.primitives.as_slice()),
        );
        groups.extend(
            page.note_areas
                .iter()
                .map(|area| area.primitives.as_slice()),
        );
        let requests: Vec<_> = groups
            .into_iter()
            .flatten()
            .filter_map(|primitive| match primitive {
                Primitive::Text(run) => text_requirement(run),
                _ => None,
            })
            .collect();
        #[cfg(any())]
        fonts.resolve(&self.font_manager, &requests)?;
        fonts.backstop(&requests, policy, aliases);
        let mut runs = BTreeMap::new();
        if count_runs {
            for request in &requests {
                *runs.entry(request.key.clone()).or_insert(0) += 1;
            }
        }
        Ok(fonts.substitutions(&runs, aliases))
    }
}

/// The text runs per chain key of `needs`.
#[cfg(any(all(), any()))]
pub(crate) fn run_counts(needs: &[FontRequirement]) -> BTreeMap<String, u32> {
    needs
        .iter()
        .map(|need| (chain_key(&need.family, need.bold, need.italic), need.runs))
        .collect()
}

/// The family and style a text run's font shorthand names first.
#[cfg(any(all(), any()))]
fn text_face(run: &crate::docx_layout::display_list::TextRunPrimitive) -> Option<(String, bool, bool)> {
    let (style, family) = run.font.split_once("px")?;
    let family = family
        .trim()
        .split(',')
        .next()
        .unwrap_or_default()
        .trim_matches(['\'', '"']);
    let bold = style.split_whitespace().any(|word| {
        matches!(word, "bold" | "bolder") || word.parse::<u16>().is_ok_and(|weight| weight >= 600)
    });
    let italic = style
        .split_whitespace()
        .any(|word| matches!(word, "italic" | "oblique"));
    Some((family.to_owned(), bold, italic))
}

#[cfg(any(all(), any()))]
fn text_requirement(run: &crate::docx_layout::display_list::TextRunPrimitive) -> Option<FontRequirement> {
    let (family, bold, italic) = text_face(run)?;
    Some(FontRequirement {
        key: chain_key(&family, bold, italic),
        family,
        bold,
        italic,
        scripts: text_scripts(run),
        characters: Default::default(),
        runs: 0,
    })
}

#[cfg(any(all(), any()))]
fn text_scripts(run: &crate::docx_layout::display_list::TextRunPrimitive) -> Vec<String> {
    let own = exav_render_ooxml::ooxml_text::paragraph_scripts_with_han_fallback([run.text.as_str()], false);
    let Some(paragraph) = run.scripts.as_deref().filter(|scripts| !scripts.is_empty()) else {
        return own;
    };
    let regional = paragraph
        .iter()
        .any(|script| matches!(script.as_str(), "cjk-jp" | "cjk-kr" | "cjk-tc"));
    let mut scripts = paragraph.clone();
    for script in own {
        if (regional && script == "cjk-sc") || scripts.contains(&script) {
            continue;
        }
        scripts.push(script);
    }
    scripts
}

