// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) fn cos(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.cos()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::cos(x)
    }
}

pub(crate) fn sin(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.sin()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::sin(x)
    }
}

pub(crate) fn sin_cosf(x: f32) -> (f32, f32) {
    #[cfg(any())]
    {
        x.sin_cos()
    }
    #[cfg(not(any()))]
    {
        (exav_render_ooxml::shim::libm::sinf(x), exav_render_ooxml::shim::libm::cosf(x))
    }
}

pub(crate) fn sin_cos(x: f64) -> (f64, f64) {
    #[cfg(any())]
    {
        x.sin_cos()
    }
    #[cfg(not(any()))]
    {
        (exav_render_ooxml::shim::libm::sin(x), exav_render_ooxml::shim::libm::cos(x))
    }
}

