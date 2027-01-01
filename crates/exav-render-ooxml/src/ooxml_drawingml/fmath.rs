// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#[cfg(all())]
pub(crate) fn log10(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.log10()
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::log10(x)
    }
}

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
        correctly_rounded_hypot(x, y)
    }
}

pub fn correctly_rounded_hypot(x: f64, y: f64) -> f64 {
    if x.is_infinite() || y.is_infinite() {
        return f64::INFINITY;
    }
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    let (a, b) = if x.abs() >= y.abs() {
        (x.abs(), y.abs())
    } else {
        (y.abs(), x.abs())
    };
    if b == 0.0 || a > b * 134_217_728.0 {
        return a;
    }

    let (a, ea) = hypot_significand(a);
    let (b, eb) = hypot_significand(b);
    let squared = HypotInteger::<3>::square(a)
        .shl(2 * (ea - eb) as u32)
        .add(HypotInteger::square(b));
    let root_bits = squared.bit_len().div_ceil(2) as i32;
    let precision = (eb + root_bits + 1074).clamp(1, 53);
    let shift = 2 * (precision + 1 - root_bits);
    let mut sticky = false;
    let radicand = if shift >= 0 {
        squared.shl(shift as u32).low_u128()
    } else {
        let truncated = squared.shr((-shift) as u32);
        sticky = truncated.shl((-shift) as u32) != squared;
        truncated.low_u128()
    };
    let (root, remainder) = hypot_integer_sqrt(radicand);
    sticky |= remainder != 0;
    let round_up = root & 1 != 0 && (sticky || root & 2 != 0);
    let mut rounded = (root >> 1) + u64::from(round_up);
    let mut exponent = eb - shift / 2 + 1;
    if rounded == 1 << 53 {
        rounded >>= 1;
        exponent += 1;
    }
    if exponent == -1074 && rounded < 1 << 52 {
        return f64::from_bits(rounded);
    }
    if exponent + 1075 >= 2047 {
        return f64::INFINITY;
    }
    f64::from_bits(((exponent + 1075) as u64) << 52 | (rounded & 0x000f_ffff_ffff_ffff))
}

fn hypot_significand(value: f64) -> (u64, i32) {
    let bits = value.to_bits();
    let exponent = (bits >> 52) as i32;
    let fraction = bits & 0x000f_ffff_ffff_ffff;
    if exponent == 0 {
        let shift = fraction.leading_zeros() - 11;
        (fraction << shift, -1074 - shift as i32)
    } else {
        (fraction | (1 << 52), exponent - 1075)
    }
}

fn hypot_integer_sqrt(value: u128) -> (u64, u128) {
    let mut remainder = value;
    let mut root = 0;
    let mut place = 1u128 << ((127 - value.leading_zeros()) & !1);
    while place != 0 {
        let trial = root + place;
        if remainder >= trial {
            remainder -= trial;
            root = (root >> 1) + place;
        } else {
            root >>= 1;
        }
        place >>= 2;
    }
    (root as u64, remainder)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HypotInteger<const N: usize>([u64; N]);

impl<const N: usize> HypotInteger<N> {
    fn square(value: u64) -> Self {
        let squared = u128::from(value) * u128::from(value);
        let mut result = Self([0; N]);
        result.0[0] = squared as u64;
        result.0[1] = (squared >> 64) as u64;
        result
    }

    fn shl(self, shift: u32) -> Self {
        let words = (shift / 64) as usize;
        let bits = shift % 64;
        let mut result = Self([0; N]);
        for (i, word) in self.0.into_iter().enumerate() {
            if i + words < N {
                result.0[i + words] |= word << bits;
            }
            if bits != 0 && i + words + 1 < N {
                result.0[i + words + 1] |= word >> (64 - bits);
            }
        }
        result
    }

    fn shr(self, shift: u32) -> Self {
        let words = (shift / 64) as usize;
        let bits = shift % 64;
        let mut result = Self([0; N]);
        for (i, word) in result.0.iter_mut().enumerate() {
            if i + words < N {
                *word = self.0[i + words] >> bits;
            }
            if bits != 0 && i + words + 1 < N {
                *word |= self.0[i + words + 1] << (64 - bits);
            }
        }
        result
    }

    fn add(self, other: Self) -> Self {
        let mut result = Self([0; N]);
        let mut carry = 0;
        for ((word, a), b) in result.0.iter_mut().zip(self.0).zip(other.0) {
            let sum = u128::from(a) + u128::from(b) + carry;
            *word = sum as u64;
            carry = sum >> 64;
        }
        result
    }

    fn bit_len(self) -> u32 {
        for (i, word) in self.0.into_iter().enumerate().rev() {
            if word != 0 {
                return i as u32 * 64 + 64 - word.leading_zeros();
            }
        }
        0
    }

    fn low_u128(self) -> u128 {
        u128::from(self.0[0]) | (u128::from(self.0[1]) << 64)
    }
}

pub(crate) fn pow(x: f64, y: f64) -> f64 {
    #[cfg(any())]
    {
        x.powf(y)
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::pow(x, y)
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

pub(crate) fn tan(x: f64) -> f64 {
    #[cfg(any())]
    {
        x.tan()
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::tan(x)
    }
}

#[cfg(all())]
pub(crate) fn log(x: f64, base: f64) -> f64 {
    #[cfg(any())]
    {
        x.log(base)
    }
    #[cfg(not(any()))]
    {
        crate::shim::libm::log(x) / crate::shim::libm::log(base)
    }
}

pub(crate) fn sin_cos(x: f64) -> (f64, f64) {
    #[cfg(any())]
    {
        x.sin_cos()
    }
    #[cfg(not(any()))]
    {
        (sin(x), cos(x))
    }
}

#[cfg(all())]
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

