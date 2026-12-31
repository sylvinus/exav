// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::sync::Arc;

#[derive(Clone)]
pub struct Host {
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    entropy: Arc<dyn Fn() -> u64 + Send + Sync>,
    timer: Arc<dyn Fn() -> f64 + Send + Sync>,
}

impl Host {
}
