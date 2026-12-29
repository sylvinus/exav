// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
#[cfg(all())]
use std::collections::HashMap;
use std::sync::Arc;

use crate::pptx_edit::DeckSession;

#[doc(hidden)]
#[derive(Default)]
pub struct MetafileSvgCache {
    #[cfg(all())]
    entries: HashMap<String, Option<Arc<[u8]>>>,
    #[cfg(all())]
    session: exav_office_base::ooxml_metafile::SvgSession,
}

impl MetafileSvgCache {
    #[cfg(all())]
    pub fn resolve(&mut self, key: &str, bytes: &[u8]) -> Option<Arc<[u8]>> {
        if let Some(svg) = self.entries.get(key) {
            return svg.clone();
        }
        if !exav_office_base::ooxml_metafile::is_metafile(bytes) {
            return None;
        }
        let svg = self.session.convert(bytes).map(Arc::from);
        self.entries.insert(key.to_owned(), svg.clone());
        svg
    }
}

impl DeckSession {
    /// Resolves a cached display copy without changing the source media.
    pub fn metafile_svg(&self, part_path: &str) -> Option<Arc<[u8]>> {
        #[cfg(not(all()))]
        {
            self.metafile_svgs.borrow_mut().resolve(part_path, &[])
        }
        #[cfg(all())]
        {
            if let Some(svg) = self.metafile_svgs.borrow().entries.get(part_path) {
                return svg.clone();
            }
            let bytes = self.media_bytes(part_path).ok()?;
            self.metafile_svgs.borrow_mut().resolve(part_path, &bytes)
        }
    }
}

