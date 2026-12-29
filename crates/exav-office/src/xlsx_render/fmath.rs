// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
pub(crate) fn cos(x: f32) -> f32 {
    #[cfg(any())]
    {
        x.cos()
    }
    #[cfg(not(any()))]
    {
        exav_office_base::shim::libm::cosf(x)
    }
}

pub(crate) fn sin(x: f32) -> f32 {
    #[cfg(any())]
    {
        x.sin()
    }
    #[cfg(not(any()))]
    {
        exav_office_base::shim::libm::sinf(x)
    }
}
