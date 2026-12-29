// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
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

