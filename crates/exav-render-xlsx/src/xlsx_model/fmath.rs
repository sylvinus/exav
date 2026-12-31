// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) fn log10(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.log10()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::log10(x)
    }
}

pub(crate) fn powi(a: f64, b: i32) -> f64 {
    #[cfg(any())]
    {
        a.powi(b)
    }
    #[cfg(not(any()))]
    {
        let (mut a, mut b) = (a, b);
        let recip = b < 0;
        let mut r = 1.0;
        loop {
            if b & 1 != 0 {
                r *= a;
            }
            b /= 2;
            if b == 0 {
                break;
            }
            a *= a;
        }
        if recip { 1.0 / r } else { r }
    }
}
