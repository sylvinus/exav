// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) fn atan2(y: f64, x: f64) -> f64 {
    #[cfg(any())]
    {
        y.atan2(x)
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::atan2(y, x)
    }
}

pub(crate) fn cos(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.cos()
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::cos(x)
    }
}

pub(crate) fn hypot(x: f64, y: f64) -> f64 {
    #[cfg(any())]
    {
        x.hypot(y)
    }
    #[cfg(not(any()))]
    {
        crate::ooxml_drawingml::correctly_rounded_hypot(x, y)
    }
}

pub(crate) fn sin(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.sin()
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::sin(x)
    }
}

pub(crate) fn sin_cos(x: f64) -> (f64, f64) {
    #[cfg(any())]
    {
        x.sin_cos()
    }
    #[cfg(not(any()))]
    {
        (crate::shim::libm::sin(x), crate::shim::libm::cos(x))
    }
}

