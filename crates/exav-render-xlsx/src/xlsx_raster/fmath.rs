// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) fn sin_cos(x: f32) -> (f32, f32) {
    #[cfg(any())]
    {
        x.sin_cos()
    }
    #[cfg(not(any()))]
    {
        (exav_render_ooxml::shim::libm::sinf(x), exav_render_ooxml::shim::libm::cosf(x))
    }
}
