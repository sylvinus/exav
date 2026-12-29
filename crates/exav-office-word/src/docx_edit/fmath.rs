// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
pub(crate) fn atan2(y: f64, x: f64) -> f64 {
    #[cfg(any())]
    {
        y.atan2(x)
    }
    #[cfg(not(any()))]
    {
        exav_office_base::shim::libm::atan2(y, x)
    }
}

pub(crate) fn cos(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.cos()
    }
    #[cfg(not(any()))]
    {
        exav_office_base::shim::libm::cos(x)
    }
}

pub(crate) fn hypot(x: f64, y: f64) -> f64 {
    #[cfg(any())]
    {
        x.hypot(y)
    }
    #[cfg(not(any()))]
    {
        exav_office_base::ooxml_drawingml::correctly_rounded_hypot(x, y)
    }
}

pub(crate) fn pow(x: f64, y: f64) -> f64 {
    #[cfg(any())]
    {
        x.powf(y)
    }
    #[cfg(not(any()))]
    {
        exav_office_base::shim::libm::pow(x, y)
    }
}

pub(crate) fn sin(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.sin()
    }
    #[cfg(not(any()))]
    {
        exav_office_base::shim::libm::sin(x)
    }
}

pub(crate) fn sin_cos(x: f64) -> (f64, f64) {
    #[cfg(any())]
    {
        x.sin_cos()
    }
    #[cfg(not(any()))]
    {
        (exav_office_base::shim::libm::sin(x), exav_office_base::shim::libm::cos(x))
    }
}

