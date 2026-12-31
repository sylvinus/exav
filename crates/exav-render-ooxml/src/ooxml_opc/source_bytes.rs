// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::mem::{MaybeUninit, size_of};
use std::sync::Arc;

use crate::ooxml_opc::SourceContainer;

#[doc(hidden)]
pub struct SourceContainerBuilder {
    bytes: Arc<[u8]>,
    position: usize,
}

#[doc(hidden)]
pub struct SourceContainerInitializer {
    bytes: Arc<[MaybeUninit<u8>]>,
    position: usize,
}

impl SourceContainerInitializer {
    #[doc(hidden)]
    pub fn new(length: usize) -> Result<Self, String> {
        if length > isize::MAX as usize - 2 * size_of::<usize>() {
            return Err("cannot allocate source bytes: length overflows".to_owned());
        }
        Ok(Self {
            bytes: Arc::new_uninit_slice(length),
            position: 0,
        })
    }

    #[doc(hidden)]
    pub fn advance(&mut self, max_bytes: usize) -> Result<usize, String> {
        if max_bytes == 0 {
            return Err("source initialization budget must be positive".to_owned());
        }
        let count = max_bytes.min(self.bytes.len() - self.position);
        let bytes = Arc::get_mut(&mut self.bytes)
            .ok_or_else(|| "source bytes are already shared".to_owned())?;
        for byte in &mut bytes[self.position..self.position + count] {
            byte.write(0);
        }
        self.position += count;
        Ok(count)
    }

    #[doc(hidden)]
    pub fn is_ready(&self) -> bool {
        self.position == self.bytes.len()
    }

    #[doc(hidden)]
    pub fn finish(self) -> Result<SourceContainerBuilder, String> {
        if !self.is_ready() {
            return Err("source initialization is incomplete".to_owned());
        }
        Ok(SourceContainerBuilder {
            // Every element was initialized by advance before is_ready became true.
            bytes: vec![0; self.bytes.len()].into(),
            position: 0,
        })
    }
}

impl SourceContainerBuilder {
    pub fn new(length: usize) -> Result<Self, String> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|error| format!("cannot allocate source bytes: {error}"))?;
        bytes.resize(length, 0);
        Ok(Self {
            bytes: bytes.into(),
            position: 0,
        })
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), String> {
        let end = self
            .position
            .checked_add(bytes.len())
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "source bytes exceed declared length".to_owned())?;
        Arc::get_mut(&mut self.bytes)
            .ok_or_else(|| "source bytes are already shared".to_owned())?[self.position..end]
            .copy_from_slice(bytes);
        self.position = end;
        Ok(())
    }

    pub fn finish(self) -> Result<SourceContainer, String> {
        if self.position != self.bytes.len() {
            return Err("source bytes are shorter than declared length".to_owned());
        }
        Ok(SourceContainer(self.bytes))
    }
}

