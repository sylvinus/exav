// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) fn cos(x: f32) -> f32 {
    #[cfg(any())]
    {
        x.cos()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::cosf(x)
    }
}

pub(crate) fn sin(x: f32) -> f32 {
    #[cfg(any())]
    {
        x.sin()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::sinf(x)
    }
}
