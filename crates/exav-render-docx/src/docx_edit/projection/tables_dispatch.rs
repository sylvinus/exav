// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use super::{ProjectionFamily, ProjectionHooks};

pub(super) struct Hooks;
pub(super) type StoryData = ();

impl ProjectionHooks for Hooks {
    fn family(&self) -> ProjectionFamily {
        ProjectionFamily::Tables
    }
}
