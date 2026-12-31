// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
pub(crate) fn acos(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.acos()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::acos(x)
    }
}

pub(crate) fn asin(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.asin()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::asin(x)
    }
}

pub(crate) fn atan(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.atan()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::atan(x)
    }
}

pub(crate) fn atan2(y: f64, x: f64) -> f64 {
    #[cfg(any())]
    {
        y.atan2(x)
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::atan2(y, x)
    }
}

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

pub(crate) fn cosh(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.cosh()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::cosh(x)
    }
}

pub(crate) fn exp(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.exp()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::exp(x)
    }
}

pub(crate) fn ln(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.ln()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::log(x)
    }
}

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

pub(crate) fn pow(x: f64, y: f64) -> f64 {
    #[cfg(any())]
    {
        x.powf(y)
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::pow(x, y)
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

pub(crate) fn sinh(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.sinh()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::sinh(x)
    }
}

pub(crate) fn tan(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.tan()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::tan(x)
    }
}

pub(crate) fn tanh(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.tanh()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::tanh(x)
    }
}

pub(crate) fn log(x: f64, base: f64) -> f64 {
    #[cfg(any())]
    {
        x.log(base)
    }
    #[cfg(not(any()))]
    {
        ln(x) / ln(base)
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

pub(crate) fn acosh(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.acosh()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::acosh(x)
    }
}

pub(crate) fn asinh(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.asinh()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::asinh(x)
    }
}

pub(crate) fn atanh(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.atanh()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::atanh(x)
    }
}

pub(crate) fn ln_1p(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.ln_1p()
    }
    #[cfg(not(any()))]
    {
        exav_render_ooxml::shim::libm::log1p(x)
    }
}
