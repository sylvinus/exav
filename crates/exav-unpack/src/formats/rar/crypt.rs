//! AES-CBC decryption of the bytes of a RAR archive as they are read: a
//! member's packed data, and the headers of an archive that encrypts them.

use aes::cipher::{BlockModeDecrypt, Iv, Key, KeyIvInit};
use std::io::Read;

type Cbc128 = cbc::Decryptor<aes::Aes128>;
type Cbc256 = cbc::Decryptor<aes::Aes256>;

/// The cipher of a RAR version, keyed: AES-128 for RAR3 and RAR4, AES-256 for
/// RAR5. The chain of blocks goes on from one call to the next.
pub(super) enum Cipher {
    Aes128(Cbc128),
    Aes256(Cbc256),
}

impl Cipher {
    pub(super) fn rar3(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Cipher::Aes128(Cbc128::new(
            Key::<Cbc128>::cast_from_core(key),
            Iv::<Cbc128>::cast_from_core(iv),
        ))
    }

    pub(super) fn rar5(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Cipher::Aes256(Cbc256::new(
            Key::<Cbc256>::cast_from_core(key),
            Iv::<Cbc256>::cast_from_core(iv),
        ))
    }

    /// Decrypt `data` in place, its whole blocks; a tail short of one is left.
    pub(super) fn decrypt(&mut self, data: &mut [u8]) {
        let (blocks, _) = aes::Block::slice_as_chunks_mut(data);
        match self {
            Cipher::Aes128(c) => c.decrypt_blocks(blocks),
            Cipher::Aes256(c) => c.decrypt_blocks(blocks),
        }
    }
}

/// How much of the source is read and decrypted at a time.
const STEP: usize = 64 * 1024;

/// A reader of the plain bytes of what `inner` reads encrypted. The tail of
/// the stream short of a cipher block is dropped, as the readers that hold the
/// whole member drop it.
pub(super) struct Decrypting<'a> {
    inner: &'a mut dyn Read,
    cipher: Cipher,
    buf: Vec<u8>,
    /// The plain bytes in `buf[start..ready]`, then `held` bytes read and not
    /// yet a whole block.
    start: usize,
    ready: usize,
    held: usize,
    done: bool,
}

impl<'a> Decrypting<'a> {
    pub(super) fn new(inner: &'a mut dyn Read, cipher: Cipher) -> Self {
        Decrypting {
            inner,
            cipher,
            buf: vec![0; STEP],
            start: 0,
            ready: 0,
            held: 0,
            done: false,
        }
    }

    fn refill(&mut self) -> std::io::Result<()> {
        self.buf.copy_within(self.ready..self.ready + self.held, 0);
        let held = self.held;
        let n = loop {
            match self.inner.read(&mut self.buf[held..]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        self.start = 0;
        if n == 0 {
            self.done = true;
            self.ready = 0;
            self.held = 0;
            return Ok(());
        }
        let total = held + n;
        let whole = total - total % 16;
        self.cipher.decrypt(&mut self.buf[..whole]);
        self.ready = whole;
        self.held = total - whole;
        Ok(())
    }
}

impl Read for Decrypting<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.start == self.ready {
            if self.done {
                return Ok(0);
            }
            self.refill()?;
        }
        let n = out.len().min(self.ready - self.start);
        out[..n].copy_from_slice(&self.buf[self.start..self.start + n]);
        self.start += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockModeEncrypt, KeyIvInit};

    /// Whatever sizes the source gives and the reader is asked for, the plain
    /// bytes are the same, and the tail short of a block is dropped.
    #[test]
    fn reads_the_plain_bytes_at_any_step() {
        let (key, iv) = ([7u8; 16], [9u8; 16]);
        let plain: Vec<u8> = (0..70_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut enc = plain[..plain.len() - plain.len() % 16].to_vec();
        let mut c = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv).unwrap();
        let (blocks, _) = aes::Block::slice_as_chunks_mut(&mut enc);
        c.encrypt_blocks(blocks);
        enc.extend_from_slice(&[1, 2, 3]);
        for (src_step, step) in [(1usize, 1usize), (5, 16), (100_000, 7), (4093, 65_536)] {
            struct Slow<'a>(&'a [u8], usize);
            impl Read for Slow<'_> {
                fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                    let n = b.len().min(self.1).min(self.0.len());
                    b[..n].copy_from_slice(&self.0[..n]);
                    self.0 = &self.0[n..];
                    Ok(n)
                }
            }
            let mut src = Slow(&enc, src_step);
            let mut r = Decrypting::new(&mut src, Cipher::rar3(&key, &iv));
            let mut got = Vec::new();
            let mut buf = vec![0u8; step];
            loop {
                match r.read(&mut buf).unwrap() {
                    0 => break,
                    n => got.extend_from_slice(&buf[..n]),
                }
            }
            assert_eq!(
                got,
                plain[..plain.len() - plain.len() % 16],
                "{src_step} {step}"
            );
        }
    }
}
