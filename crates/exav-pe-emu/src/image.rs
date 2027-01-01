//! Loading a PE into the emulator's address space, and dumping it back out.
//!
//! Loading follows what the Windows loader does to the parts a stub can
//! observe: headers at the image base, each section at its virtual address,
//! zero-fill where the virtual size exceeds the raw size. No relocations (the
//! emulator maps at the image's preferred base, so there are none to apply) and
//! no import binding here (the stub resolves its own, with a hand from
//! [`crate::win::Env::bind_imports`]).
//!
//! The one piece of loader work this module parses but [`crate::run`] performs
//! is the **TLS directory** (data directory 9): its callbacks run, with
//! `DLL_PROCESS_ATTACH`, before the entry point, because a packer can put its
//! unpacking there precisely so a tool that starts at the entry point sees
//! nothing. [`PeImage::tls_dir`] is the directory's `(rva, size)`; the run
//! driver reads the `IMAGE_TLS_DIRECTORY32` it points at.
//!
//! Dumping is the reverse, with one deliberate difference: the dump is written
//! in **memory layout**, with `PointerToRawData == VirtualAddress` and the file
//! alignment raised to the section alignment. That is what makes the dump a
//! valid PE that the scanner's own parser and every signature can read, without
//! having to reconstruct the packer's original section table. The import slots
//! hold the emulator's trap addresses; [`crate::rebuild`] then writes an import
//! table that names what they stand for.

use crate::mem::Mem;
use crate::pe::{LOADER_MAX_SECTIONS, PE32, Pe, field};

#[derive(Debug, Clone)]
pub struct Section {
    pub vaddr: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
}

#[derive(Debug)]
pub struct PeImage {
    pub base: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry_rva: u32,
    pub section_align: u32,
    /// File alignment. The loader rounds `PointerToRawData` *down* to this, and
    /// packers rely on it: NSPack points its entry section at an unaligned
    /// offset holding zeros, so a loader that takes the field literally
    /// executes nothing while Windows executes the code at the rounded-down
    /// offset.
    pub file_align: u32,
    /// Whether the image is a DLL. Its entry point is `DllMain`, which takes
    /// three arguments: a stub that reads them off an empty stack faults
    /// immediately.
    pub is_dll: bool,
    /// Import directory (RVA, size). A packed image imports the two or three
    /// functions its stub needs, and the *loader*, not the stub, fills those
    /// slots in. Emulating that binding is what lets the stub call them.
    pub import_dir: (u32, u32),
    /// TLS directory (RVA, size), data directory 9. Zero when absent. The run
    /// driver reads the `IMAGE_TLS_DIRECTORY32` here and runs its callbacks
    /// before the entry point, as the Windows loader does.
    pub tls_dir: (u32, u32),
    pub sections: Vec<Section>,
    /// Offset of the section table within the file, so the dump can patch it.
    pub(crate) sec_table_off: usize,
    /// Offset of the PE signature.
    pub(crate) pe_off: usize,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(o)?, *d.get(o + 1)?]))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(o)?,
        *d.get(o + 1)?,
        *d.get(o + 2)?,
        *d.get(o + 3)?,
    ]))
}

impl PeImage {
    /// Parse a 32-bit PE. Returns `None` for anything the emulator cannot run:
    /// a non-PE, a PE32+ (the interpreter is 32-bit), or headers that do not
    /// fit the file.
    pub fn parse(data: &[u8]) -> Option<PeImage> {
        let pe = Pe::parse(data)?;
        let opt = pe.optional.as_ref()?;
        // PE32+ and ROM images have another magic.
        if pe.machine != 0x14c
            || opt.magic != PE32
            || !(1..=LOADER_MAX_SECTIONS).contains(&usize::from(pe.section_count))
            || pe.sections_cut
        {
            return None;
        }
        let directory = |i: usize| pe.directory(i).map_or((0, 0), |d| (d.address, d.size));
        let sections = pe
            .sections
            .iter()
            .map(|s| Section {
                vsize: s.virtual_size,
                vaddr: s.virtual_address,
                raw_size: s.raw_size,
                raw_ptr: s.raw_pointer,
            })
            .collect::<Vec<_>>();
        let (entry_rva, base) = (opt.entry_point, opt.image_base as u32);
        let section_align = opt.section_alignment.max(0x1000);
        let (file_align, size_of_image, size_of_headers) =
            (opt.file_alignment, opt.size_of_image, opt.size_of_headers);
        let (import_dir, tls_dir) = (
            directory(field::DIRECTORY_IMPORT),
            directory(field::DIRECTORY_TLS),
        );
        let (is_dll, sec_table_off, pe_off) =
            (pe.is_dll(), pe.section_table_at(), pe.e_lfanew as usize);
        // A `SizeOfImage` that does not cover the sections is common in packed
        // files; take the larger of the two so nothing is mapped short.
        let span = sections
            .iter()
            .map(|s| {
                s.vaddr
                    .saturating_add(s.vsize.max(s.raw_size))
                    .saturating_add(section_align - 1)
                    & !(section_align - 1)
            })
            .max()
            .unwrap_or(0);
        let size_of_image = size_of_image.max(span).max(0x1000);

        Some(PeImage {
            base,
            size_of_image,
            size_of_headers: size_of_headers.min(0x1000),
            entry_rva,
            section_align,
            file_align,
            is_dll,
            import_dir,
            tls_dir,
            sections,
            sec_table_off,
            pe_off,
        })
    }

    /// Index of the section containing `rva`.
    pub fn section_of(&self, rva: u32) -> Option<usize> {
        self.sections.iter().position(|s| {
            let end = s
                .vaddr
                .saturating_add(s.vsize.max(s.raw_size).max(self.section_align));
            rva >= s.vaddr && rva < end
        })
    }

    /// Map the image at its preferred base: headers, then every section with
    /// its raw bytes and the zero fill beyond them.
    pub fn map_into(&self, data: &[u8], mem: &mut Mem) -> Result<(), MapFailed> {
        mem.map(self.base, self.size_of_image)
            .map_err(|_| MapFailed)?;
        let hdr_len = (self.size_of_headers as usize).min(data.len());
        mem.write_bytes(self.base, &data[..hdr_len])
            .map_err(|_| MapFailed)?;
        for s in &self.sections {
            let vlen = s.vsize.max(s.raw_size);
            if vlen == 0 {
                continue;
            }
            let addr = self.base.wrapping_add(s.vaddr);
            mem.map(addr, vlen).map_err(|_| MapFailed)?;
            // What the loader reads, not what the field says. It rounds
            // `PointerToRawData` down to a **512-byte** boundary (the sector
            // size, not the declared file alignment), and packers rely on it
            // both ways: NSPack points its entry section at an unaligned offset
            // holding zeros (the code lives at the rounded-down offset), while
            // FSG declares a 4 KiB file alignment with a section at 0xe00 that
            // must *not* be rounded to 4 KiB. An image whose file alignment is
            // below 512 is mapped exactly as it lies.
            let start = self.raw_start(s);
            let end = start.saturating_add(self.raw_len(s)).min(data.len());
            if start < end {
                let bytes = &data[start..end];
                let take = bytes.len().min(align_up(vlen, 0x1000) as usize);
                mem.write_bytes(addr, &bytes[..take])
                    .map_err(|_| MapFailed)?;
            }
        }
        // The image as loaded is the baseline: from here on, a dirty page means
        // the stub wrote it.
        mem.clear_dirty(self.base, self.size_of_image);
        mem.watch(self.base, self.size_of_image);
        Ok(())
    }

    /// Where the loader reads the bytes of `s` from in the file.
    fn raw_start(&self, s: &Section) -> usize {
        if self.file_align >= 0x200 {
            (s.raw_ptr & !0x1ffu32) as usize
        } else {
            s.raw_ptr as usize
        }
    }

    /// How many bytes the loader reads for `s` from [`Self::raw_start`]: up to
    /// the end of its raw data rounded up to the file alignment, so a
    /// `SizeOfRawData` that is no multiple of it reads the rest of the block.
    /// A packed file can keep its import descriptor there.
    fn raw_len(&self, s: &Section) -> usize {
        let size = s.raw_size as usize;
        let align = self.file_align;
        if size == 0 || !(0x200..=0x1_0000).contains(&align) || !align.is_power_of_two() {
            return size;
        }
        let end = (s.raw_ptr as usize).saturating_add(size);
        end.next_multiple_of(align as usize) - self.raw_start(s)
    }

    /// The four bytes at `rva` as [`Self::map_into`] loads them, before the
    /// stub runs: from the section's raw data, zero where it has none.
    pub(crate) fn loaded_bytes(&self, file: &[u8], rva: u32) -> [u8; 4] {
        let mut out = [0u8; 4];
        for (i, byte) in out.iter_mut().enumerate() {
            let Some(at) = rva.checked_add(i as u32) else {
                break;
            };
            // The section mapped last is the one whose bytes are there.
            for s in self.sections.iter().rev() {
                let vlen = s.vsize.max(s.raw_size);
                let Some(off) = at.checked_sub(s.vaddr).filter(|&o| o < vlen) else {
                    continue;
                };
                if (off as usize) < self.raw_len(s) {
                    let from = self.raw_start(s).saturating_add(off as usize);
                    *byte = file.get(from).copied().unwrap_or(0);
                }
                break;
            }
        }
        out
    }

    /// Make the pages holding the headers read-only, as the Windows loader maps
    /// them. Called once the loader-side work that writes into the image
    /// (import binding, the TLS index) is done. An image with a section inside
    /// the header page is left writable: there the headers share their page
    /// with section data.
    pub fn protect_headers(&self, mem: &mut Mem) {
        let end = align_up(self.size_of_headers, crate::mem::PAGE_SIZE as u32);
        if self.sections.iter().any(|s| s.vaddr < end) {
            return;
        }
        mem.set_read_only(self.base, end, true);
    }

    /// End of the part of the image worth dumping: past the last section that
    /// carries data, rounded to the section alignment.
    fn content_end(&self) -> u32 {
        let mut end = self.size_of_headers.max(self.section_align);
        for s in &self.sections {
            let len = s.vsize.max(s.raw_size);
            end = end.max(align_up(s.vaddr.saturating_add(len), self.section_align));
        }
        end
    }

    /// How long the dump of the image is.
    ///
    /// Only the part of the image that holds content is written out. A packed
    /// file routinely declares a `SizeOfImage` far larger than anything it
    /// fills, and copying tens of megabytes of never-touched zeros costs memory
    /// and buys the scanner nothing.
    pub fn dump_len(&self) -> usize {
        self.content_end().min(self.size_of_image) as usize
    }

    /// Rebuild a PE file from the emulated memory, with `oep_rva` as the entry
    /// point. Sections are written at their virtual addresses, so the result is
    /// a memory-layout dump: the same shape a debugger's "dump process" gives.
    pub fn dump(&self, mem: &mut Mem, file: &[u8], oep_rva: u32, cap: usize) -> Option<Vec<u8>> {
        let total = self.dump_len();
        if total > cap || total < 0x40 {
            return None;
        }
        let mut out = mem.snapshot(self.base, total);
        let pe = self.pe_off;
        if out.len() < pe + field::COFF_END + 0xe0 {
            return None;
        }
        // A stub is free to overwrite its own headers once the loader is done
        // with them, and several do precisely so that a memory dump is not a
        // valid PE. The header bytes are not the payload, though: the *file*
        // still has them, and they parsed, so the dump takes them from there
        // rather than throwing away a reconstructed image over a wiped `MZ`.
        if out[..2] != *b"MZ" || out[pe..pe + 4] != *b"PE\0\0" {
            let hdr_len = (self.size_of_headers as usize)
                .min(file.len())
                .min(out.len());
            if hdr_len < pe + field::COFF_END + 0xe0 {
                return None;
            }
            out[..hdr_len].copy_from_slice(&file[..hdr_len]);
        }
        self.restore_wiped_addresses(&mut out);
        self.lay_out_as_memory(&mut out, oep_rva);
        Some(out)
    }

    /// Put back the virtual addresses and sizes of the sections that the stub
    /// zeroed in memory (Exe32pack zeroes both of every section), from the
    /// section table of the file, so that every RVA of the dump maps.
    ///
    /// Only when the two tables are the same table: the image in memory has as
    /// many sections, laid out at the same place, and every section whose
    /// address is not zero has the address the file gives. A stub that
    /// rebuilt the table as something else keeps what it wrote.
    fn restore_wiped_addresses(&self, out: &mut [u8]) {
        let pe = self.pe_off;
        let in_memory = |out: &[u8], i: usize| -> Option<(u32, u32)> {
            let at = self
                .sec_table_off
                .checked_add(i.checked_mul(field::SECTION_SIZE)?)?;
            Some((
                u32_at(out, at + field::SECTION_VIRTUAL_ADDRESS)?,
                u32_at(out, at + field::SECTION_VIRTUAL_SIZE)?,
            ))
        };
        let same_place = u16_at(out, pe.saturating_add(field::COFF_SECTIONS))
            .is_some_and(|n| usize::from(n) == self.sections.len())
            && u16_at(out, pe.saturating_add(field::COFF_OPTIONAL_SIZE)).is_some_and(|size| {
                pe.checked_add(field::COFF_END + usize::from(size)) == Some(self.sec_table_off)
            });
        if !same_place {
            return;
        }
        let mut wiped = Vec::new();
        for (i, s) in self.sections.iter().enumerate() {
            match in_memory(out, i) {
                Some((0, 0)) => wiped.push(i),
                Some((vaddr, _)) if vaddr == s.vaddr => {}
                _ => return,
            }
        }
        for i in wiped {
            let s = &self.sections[i];
            let at = self.sec_table_off + i * field::SECTION_SIZE;
            write_u32(out, at + field::SECTION_VIRTUAL_SIZE, s.vsize);
            write_u32(out, at + field::SECTION_VIRTUAL_ADDRESS, s.vaddr);
        }
    }

    /// Rewrite the fields of the headers in `out`, the bytes of the image as
    /// it lies in memory, so that a reader of files finds every section where
    /// the memory has it: file alignment := section alignment, and the raw
    /// pointer and size of every section := its address and its size
    /// rounded up to the alignment. Nothing but those header fields (and the
    /// entry point) changes.
    pub fn lay_out_as_memory(&self, out: &mut [u8], oep_rva: u32) {
        let opt = self.pe_off + field::COFF_END;
        write_u32(out, opt + field::OPT_ENTRY, oep_rva);
        write_u32(out, opt + field::OPT_FILE_ALIGNMENT, self.section_align);
        write_u32(out, opt + field::OPT_SIZE_OF_IMAGE, self.size_of_image);
        write_u32(out, opt + field::OPT_SIZE_OF_HEADERS, self.section_align);
        for (i, s) in self.sections.iter().enumerate() {
            let off = self.sec_table_off + i * field::SECTION_SIZE;
            if off + field::SECTION_SIZE > out.len() {
                break;
            }
            let vlen = align_up(s.vsize.max(s.raw_size), self.section_align);
            let vlen = vlen.min(self.size_of_image.saturating_sub(s.vaddr));
            write_u32(out, off + field::SECTION_RAW_SIZE, vlen);
            write_u32(out, off + field::SECTION_RAW_POINTER, s.vaddr);
        }
    }
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    if off + 4 <= buf.len() {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn align_up(v: u32, align: u32) -> u32 {
    v.saturating_add(align - 1) & !(align - 1)
}

/// The image did not fit the emulator's page budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapFailed;

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal but real PE32: two sections, the second holding `body`.
    pub fn build_pe(names: &[&[u8]], body: &[u8], body_section: usize) -> Vec<u8> {
        let num = names.len().max(1);
        let pe_off = 0x80usize;
        let opt_size = 0xe0usize;
        let sec_table = pe_off + 24 + opt_size;
        let headers_end = sec_table + num * 40;
        let raw_align = |x: usize| (x + 0x1ff) & !0x1ff;
        let body_raw = raw_align(headers_end.max(0x200));
        let mut d = vec![0u8; body_raw + raw_align(body.len().max(1))];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        d[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_off + 4;
        d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
        d[coff + 2..coff + 4].copy_from_slice(&(num as u16).to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry
        d[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // base
        d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // sect align
        d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        d[opt + 56..opt + 60].copy_from_slice(&(0x1000u32 * (num as u32 + 1)).to_le_bytes());
        d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        for i in 0..num {
            let s = sec_table + i * 40;
            let name = names.get(i).copied().unwrap_or(b".text");
            let n = name.len().min(8);
            d[s..s + n].copy_from_slice(&name[..n]);
            let (rp, rs) = if i == body_section {
                (body_raw as u32, body.len() as u32)
            } else {
                (body_raw as u32, 0)
            };
            d[s + 8..s + 12].copy_from_slice(&0x1000u32.to_le_bytes()); // vsize
            d[s + 12..s + 16].copy_from_slice(&(0x1000u32 * (i as u32 + 1)).to_le_bytes());
            d[s + 16..s + 20].copy_from_slice(&rs.to_le_bytes());
            d[s + 20..s + 24].copy_from_slice(&rp.to_le_bytes());
            d[s + 36..s + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
        }
        d[body_raw..body_raw + body.len()].copy_from_slice(body);
        d
    }

    #[test]
    fn maps_sections_at_their_virtual_addresses() {
        let file = build_pe(&[b".text", b".data"], b"PAYLOAD", 1);
        let pe = PeImage::parse(&file).unwrap();
        let mut mem = Mem::new(256);
        pe.map_into(&file, &mut mem).unwrap();
        assert_eq!(&mem.snapshot(0x0040_2000, 7), b"PAYLOAD");
        assert_eq!(&mem.snapshot(0x0040_0000, 2), b"MZ", "headers are mapped");
        assert!(
            !mem.is_dirty(0x0040_2000),
            "loading the file does not count as the stub writing"
        );
    }

    #[test]
    fn rejects_what_the_interpreter_cannot_run() {
        assert!(PeImage::parse(b"not a pe").is_none());
        let mut file = build_pe(&[b".text"], b"x", 0);
        // Turn it into a PE32+: the emulator is 32-bit only.
        let opt = 0x80 + 24;
        file[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        assert!(PeImage::parse(&file).is_none());
    }

    /// The loader takes 1 to 96 sections, a PE header inside the DOS header,
    /// and a count of data directories that is more than the table holds.
    #[test]
    fn the_loader_policy_is_applied_to_what_the_reader_gives() {
        let names = |n: usize| vec![&b".s"[..]; n];
        assert!(PeImage::parse(&build_pe(&names(96), b"x", 0)).is_some());
        assert!(PeImage::parse(&build_pe(&names(97), b"x", 0)).is_none());

        // The PE header at 0x10: `e_lfanew` is then 0x10, where the optional
        // header's own fields lie over the DOS header.
        let file = build_pe(&[b".text"], b"x", 0);
        let mut moved = file.clone();
        let header = file[0x80..0x80 + 24 + 0xe0 + 40].to_vec();
        moved[0x10..0x10 + header.len()].copy_from_slice(&header);
        moved[0x3c..0x40].copy_from_slice(&0x10u32.to_le_bytes());
        let pe = PeImage::parse(&moved).expect("a header at 0x10 is loaded");
        assert_eq!(pe.entry_rva, 0x1000);

        // 0x1000 directories are 16: the import directory is read.
        let mut file = build_pe(&[b".text"], b"x", 0);
        let opt = 0x80 + 24;
        file[opt + 92..opt + 96].copy_from_slice(&0x1000u32.to_le_bytes());
        file[opt + 104..opt + 112].copy_from_slice(&[0x00, 0x20, 0, 0, 0x28, 0, 0, 0]);
        assert_eq!(PeImage::parse(&file).unwrap().import_dir, (0x2000, 0x28));
        // And 1 directory has no import directory.
        file[opt + 92..opt + 96].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(PeImage::parse(&file).unwrap().import_dir, (0, 0));
    }

    #[test]
    fn a_dump_is_a_valid_pe_in_memory_layout() {
        let file = build_pe(&[b".text", b".data"], b"PAYLOAD", 1);
        let pe = PeImage::parse(&file).unwrap();
        let mut mem = Mem::new(256);
        pe.map_into(&file, &mut mem).unwrap();
        // Pretend the stub decompressed something into .text.
        mem.write_bytes(0x0040_1000, b"ORIGINAL CODE").unwrap();
        let dump = pe.dump(&mut mem, &file, 0x1000, 1 << 20).unwrap();

        let re = PeImage::parse(&dump).expect("the dump re-parses as a PE");
        assert_eq!(re.entry_rva, 0x1000);
        let text = &re.sections[0];
        assert_eq!(
            text.raw_ptr, text.vaddr,
            "raw offsets equal RVAs in a memory-layout dump"
        );
        let at = text.raw_ptr as usize;
        assert_eq!(&dump[at..at + 13], b"ORIGINAL CODE");
    }

    /// The image of two sections mapped, then its section table changed in
    /// memory by `edit(mem, table_address)`, then dumped and read back.
    fn dump_after_table_edit(edit: impl FnOnce(&mut Mem, u32)) -> PeImage {
        let file = build_pe(&[b".text", b".data"], b"PAYLOAD", 1);
        let pe = PeImage::parse(&file).unwrap();
        let mut mem = Mem::new(256);
        pe.map_into(&file, &mut mem).unwrap();
        mem.write_bytes(0x0040_1000, b"ORIGINAL CODE").unwrap();
        edit(&mut mem, 0x0040_0000 + pe.sec_table_off as u32);
        let dump = pe.dump(&mut mem, &file, 0x1000, 1 << 20).unwrap();
        PeImage::parse(&dump).expect("the dump re-parses as a PE")
    }

    fn wipe(mem: &mut Mem, table: u32, section: u32) {
        mem.write_bytes(table + section * 40, &[0; 16]).unwrap();
    }

    #[test]
    fn a_section_table_the_stub_zeroed_gets_its_addresses_back() {
        let dump = dump_after_table_edit(|mem, table| {
            wipe(mem, table, 0);
            wipe(mem, table, 1);
        });
        assert_eq!(dump.sections[0].vaddr, 0x1000);
        assert_eq!(dump.sections[0].vsize, 0x1000);
        assert_eq!(dump.sections[1].vaddr, 0x2000);
        assert_eq!(dump.sections[1].vsize, 0x1000);
        assert_eq!(dump.sections[1].raw_ptr, 0x2000);
    }

    #[test]
    fn a_zeroed_section_is_restored_beside_one_that_kept_its_address() {
        let dump = dump_after_table_edit(|mem, table| wipe(mem, table, 1));
        assert_eq!(dump.sections[0].vaddr, 0x1000);
        assert_eq!(dump.sections[1].vaddr, 0x2000);
    }

    #[test]
    fn a_section_table_of_another_length_is_not_restored() {
        let dump = dump_after_table_edit(|mem, table| {
            wipe(mem, table, 0);
            wipe(mem, table, 1);
            // NumberOfSections is at the start of the COFF header.
            mem.write_bytes(0x0040_0000 + 0x80 + 6, &[1, 0]).unwrap();
        });
        assert_eq!(dump.sections.len(), 1, "the count in memory is the dump's");
        assert_eq!(dump.sections[0].vaddr, 0);
    }

    #[test]
    fn a_section_table_the_stub_rebuilt_is_left_as_written() {
        let dump = dump_after_table_edit(|mem, table| {
            mem.write_bytes(table + 12, &0x5000u32.to_le_bytes())
                .unwrap();
            wipe(mem, table, 1);
        });
        assert_eq!(dump.sections[0].vaddr, 0x5000);
        assert_eq!(
            dump.sections[1].vaddr, 0,
            "no restore when the tables differ"
        );
    }

    #[test]
    fn a_dump_larger_than_the_cap_is_refused() {
        let file = build_pe(&[b".text"], b"x", 0);
        let pe = PeImage::parse(&file).unwrap();
        let mut mem = Mem::new(256);
        pe.map_into(&file, &mut mem).unwrap();
        assert!(pe.dump(&mut mem, &file, 0x1000, 16).is_none());
    }
}
