// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::PoisonError;

use exav_render_ooxml::fonts::{FontPolicy, FontSubstitution};
use crate::docx_layout::display_list::{DisplayList, UnreadableDisplayInput};
use crate::docx_layout::text_placement::FontChains;
use serde_json::{Value, json};

use crate::docx::font::BackstopFonts;
use crate::docx::requirements::{engine_requirements, layout_package, render_error};
use crate::docx::{Document, Error, Result};

impl Document {
    pub(crate) fn seeded_display_list<T>(
        &self,
        engine: &crate::docx_edit::EngineSession,
        package: &Value,
        policy: FontPolicy,
        layout: impl FnOnce(&str, &BTreeMap<String, Vec<u32>>) -> Result<T>,
    ) -> Result<(T, BackstopFonts, Vec<FontSubstitution>)> {
        let mut request = crate::docx_edit::layout_request::region_layout_request(package, 24.0);
        request["measurement"] = crate::docx_edit::layout_request::measurement(package);
        let mut fonts = self.fonts.lock().unwrap_or_else(PoisonError::into_inner);
        let requirements = engine_requirements(engine, &request)?;
        #[cfg(any())]
        fonts.resolve(&self.font_manager, &requirements)?;
        let mut aliases = BackstopFonts::new();
        fonts.backstop(&requirements, policy, &mut aliases);
        let report = fonts.substitutions(&crate::docx::font::run_counts(&requirements), &aliases);
        #[cfg(any())]
        let mut chains = fonts.layout_chains(&requirements);
        #[cfg(not(any()))]
        let mut chains: BTreeMap<String, Vec<u32>> = fonts
            .chains
            .iter()
            .map(|(key, ids)| (key.clone(), ids.iter().map(|id| id.to_u32()).collect()))
            .collect();
        chains.extend(
            aliases
                .iter()
                .map(|(key, (id, _))| (key.clone(), vec![id.to_u32()])),
        );
        request["measurement"]["fontChains"] = json!(chains);
        let request = request.to_string();
        let display_list = crate::docx_layout::with_measure_font_store(&mut fonts.store, || {
            layout(request.as_str(), &chains)
        });
        drop(fonts);
        Ok((display_list?, aliases, report))
    }
}

pub(crate) fn display_font_chains(
    chains: &FontChains,
    aliases: BackstopFonts,
) -> Cow<'_, FontChains> {
    if aliases.is_empty() {
        Cow::Borrowed(chains)
    } else {
        let mut chains = chains.clone();
        chains.extend(aliases.into_iter().map(|(key, (id, _))| (key, vec![id])));
        Cow::Owned(chains)
    }
}
