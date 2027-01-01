// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use super::{FontFace, FontId, RenderError, SlideRenderer, normalize_family};

impl SlideRenderer {
    #[doc(hidden)]
    pub fn remove_fallback_face(&mut self, id: u32) {
        self.coverage_faces
            .retain(|(_, _, face)| face.id.to_u32() != id);
        for faces in self.family_coverage_faces.values_mut() {
            faces.retain(|(_, _, face)| face.id.to_u32() != id);
        }
        if let Ok(cache) = self.text_layouts.get_mut() {
            cache.clear();
        }
    }

    #[doc(hidden)]
    pub fn retain_font_style(&mut self, family: &str, bold: bool, italic: bool) {
        let family = normalize_family(family);
        self.faces.retain(|(name, face_bold, face_italic), _| {
            *name != family || (*face_bold, *face_italic) == (bold, italic)
        });
    }

    #[doc(hidden)]
    pub fn register_priority_fallback_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: &[u8],
        index: usize,
    ) -> Result<u32, RenderError> {
        let id = self.register_fallback_font(family, bold, italic, bytes)?;
        let face = self.coverage_faces.pop().expect("registered fallback face");
        self.coverage_faces
            .insert(index.min(self.coverage_faces.len()), face);
        Ok(id)
    }

}
