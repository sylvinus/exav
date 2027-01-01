//! The `libm` crate itself. `std`'s trigonometric, exponential and power
//! functions may give different last bits on another platform or toolchain,
//! which could move a layout; these give the same everywhere, as upstream has.

#![allow(unused_imports)]

pub use ::libm::*;

#[cfg(test)]
mod tests {
    use super::*;

    /// glibc on aarch64 gives `10f64.powf(-5.0)` one bit more.
    #[test]
    fn gives_the_same_bits_everywhere() {
        assert_eq!(sin(1e6).to_bits(), 0xbfd6_664b_2568_d867);
        assert_eq!(pow(10.0, -5.0).to_bits(), 0x3ee4_f8b5_88e3_68f0);
    }
}
