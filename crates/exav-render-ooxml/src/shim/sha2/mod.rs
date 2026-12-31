//! `sha2` 0.10's `Sha256` as the copied code uses it, over the version exav has
//! (0.11), whose output cannot be formatted with `{:x}`.

#![allow(dead_code)]

use std::fmt;

use ::sha2::Digest as _;

#[derive(Debug, Clone, Default)]
pub struct Sha256(::sha2::Sha256);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Output([u8; 32]);

impl std::ops::Deref for Output {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Output {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl IntoIterator for Output {
    type Item = u8;
    type IntoIter = std::array::IntoIter<u8, 32>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl From<Output> for [u8; 32] {
    fn from(output: Output) -> Self {
        output.0
    }
}

impl fmt::LowerHex for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

pub trait Digest: Sized {
    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn finalize(self) -> Output;

    fn digest(data: impl AsRef<[u8]>) -> Output {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Digest for Sha256 {
    fn new() -> Self {
        Self::default()
    }

    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.0.update(data.as_ref());
    }

    fn finalize(self) -> Output {
        Output(self.0.finalize().into())
    }
}

impl std::io::Write for Sha256 {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_abc_as_published() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(format!("{:x}", Sha256::digest(b"abc")), abc);
        let mut parts = Sha256::new();
        parts.update(b"a");
        parts.update("bc");
        let out: [u8; 32] = parts.finalize().into();
        assert_eq!(out[..4], [0xba, 0x78, 0x16, 0xbf]);
    }
}
