// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use crate::pptx::{Presentation, Result};

#[derive(Clone, Debug, Default)]
pub struct OpenOptions {}

impl Presentation {
    pub fn open_with_options(bytes: &[u8], _options: &OpenOptions) -> Result<Self> {
        Self::open(bytes)
    }
}
