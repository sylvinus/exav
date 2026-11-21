//! The code of an unpacked image against the program it was packed from.
//!
//! The corpus test only asks that an image at least as large as the input comes
//! back, which a dump of the wrong memory also satisfies. Here the section that
//! holds the original's entry point is compared with the dump's at the same
//! RVA, byte for byte, apart from what the Windows loader writes: the import
//! address tables and the import directory. A packer may rebuild the imports
//! elsewhere, which changes two other things, told apart as
//! `Verdict::MatchExceptImports`: the names the tables point to, and the
//! address operands in the code that pointed at a slot of the original's table.
//!
//! The dump is a memory-layout image (a byte at its offset is the byte at that
//! RVA). When its base is not the original's, the original's relocations are
//! applied to it at the dump's base first; an original with none cannot be, and
//! `Fidelity::base_differs_unrelocatable` says so.

use exav_pe_emu::pe::{Pe, data_start};

/// Largest image built in memory from an original.
const MAX_IMAGE: usize = 256 << 20;
const MAX_DESCRIPTORS: usize = 4096;
const MAX_THUNKS: usize = 1 << 16;
const RUNS_KEPT: usize = 8;

/// The numbers are the callers' tally slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The same bytes, apart from the import tables.
    Match = 0,
    /// The same, apart from the import tables, the names they point to and the
    /// operands that address a slot of the original's table.
    MatchExceptImports = 1,
    Differs = 2,
}

#[derive(Debug)]
pub struct Fidelity {
    pub verdict: Verdict,
    /// Bytes of the original's section that holds its entry point.
    pub compared: usize,
    /// Of those, bytes left out as import tables.
    pub ignored: usize,
    /// Bytes that differ, import tables not counted.
    pub differing: usize,
    /// Of the bytes that differ and are not counted above: those in the names
    /// of the imports, and those of an operand that addressed a slot of the
    /// original's table.
    pub names: usize,
    pub references: usize,
    /// The first runs of differing bytes: RVA and length.
    pub runs: Vec<(u32, usize)>,
    /// The original's relocations were applied for a different base.
    pub rebased: bool,
    /// The bases differ and the original has no relocations to apply.
    pub base_differs_unrelocatable: bool,
    /// The dump's entry point is the original's.
    pub entry_same: bool,
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        d.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Length of the NUL-terminated string at `at`, up to 256.
fn c_len(mem: &[u8], at: usize) -> usize {
    mem.get(at..)
        .map_or(0, |s| s.iter().take(256).take_while(|&&b| b != 0).count())
}

/// The file laid out as the loader maps it: headers, then each section's raw
/// data at its RVA.
fn memory_image(file: &[u8], pe: &Pe) -> Option<Vec<u8>> {
    let o = pe.optional.as_ref()?;
    let size = usize::try_from(o.size_of_image).ok()?;
    if size > MAX_IMAGE {
        return None;
    }
    let mut mem = vec![0u8; size];
    let headers = (o.size_of_headers as usize).min(file.len()).min(size);
    mem[..headers].copy_from_slice(&file[..headers]);
    for s in &pe.sections {
        let start = data_start(s.raw_pointer, o.file_alignment) as usize;
        let mut len = s.raw_size as usize;
        if s.virtual_size != 0 {
            len = len.min(s.virtual_size as usize);
        }
        let at = s.virtual_address as usize;
        let src = file.get(start..).unwrap_or_default();
        let len = len.min(src.len()).min(size.saturating_sub(at));
        if at < size {
            mem[at..at + len].copy_from_slice(&src[..len]);
        }
    }
    Some(mem)
}

/// What the loader writes into an image, as (start, length) in RVAs, and the
/// names the import tables point to.
#[derive(Default)]
struct Imports {
    tables: Vec<(usize, usize)>,
    /// The address tables alone: the slots code calls through.
    slots: Vec<(usize, usize)>,
    names: Vec<(usize, usize)>,
}

/// The import directory, the IAT directory and every thunk array the
/// import descriptors name, with the library and function names they point to.
fn imports(pe: &Pe, mem: &[u8]) -> Imports {
    let mut found = Imports::default();
    for i in [1, 12] {
        if let Some(d) = pe.directory(i).filter(|d| d.size != 0) {
            found.tables.push((d.address as usize, d.size as usize));
            if i == 12 {
                found.slots.push((d.address as usize, d.size as usize));
            }
        }
    }
    let Some(dir) = pe.directory(1).filter(|d| d.address != 0) else {
        return found;
    };
    let word = if pe.is_64() { 8 } else { 4 };
    for i in 0..MAX_DESCRIPTORS {
        let at = dir.address as usize + i * 20;
        let (Some(oft), Some(name), Some(ft)) =
            (le32(mem, at), le32(mem, at + 12), le32(mem, at + 16))
        else {
            break;
        };
        if oft == 0 && name == 0 && ft == 0 {
            break;
        }
        if name != 0 {
            found
                .names
                .push((name as usize, c_len(mem, name as usize) + 1));
        }
        // The names are read from the lookup table, which the loader leaves
        // alone, or from the address table when there is none.
        let lookup = if oft != 0 { oft } else { ft };
        for start in [oft, ft] {
            if start == 0 {
                continue;
            }
            let mut k = 0;
            while k < MAX_THUNKS {
                let at = start as usize + k * word;
                let entry = if word == 8 {
                    le64(mem, at)
                } else {
                    le32(mem, at).map(u64::from)
                };
                k += 1;
                let Some(entry) = entry else { break };
                if entry == 0 {
                    break;
                }
                let by_ordinal = entry >> (word * 8 - 1) != 0;
                if start == lookup && !by_ordinal {
                    let hint = entry as usize;
                    found.names.push((hint, 2 + c_len(mem, hint + 2) + 1));
                }
            }
            found.tables.push((start as usize, k * word));
            if start == ft {
                found.slots.push((start as usize, k * word));
            }
        }
    }
    found
}

/// Add `delta` at every site the base relocations of `pe` list. Whether the
/// image has any.
fn rebase(mem: &mut [u8], pe: &Pe, delta: u64) -> bool {
    let Some(dir) = pe.directory(5).filter(|d| d.size != 0) else {
        return false;
    };
    let (start, end) = (dir.address as usize, (dir.address + dir.size) as usize);
    let mut block = start;
    while block + 8 <= end.min(mem.len()) {
        let (Some(page), Some(size)) = (le32(mem, block), le32(mem, block + 4)) else {
            break;
        };
        if size < 8 {
            break;
        }
        for e in (block + 8..(block + size as usize).min(mem.len())).step_by(2) {
            let entry = u16::from_le_bytes([mem[e], mem[e + 1]]);
            let site = page as usize + usize::from(entry & 0xfff);
            match entry >> 12 {
                3 => {
                    if let Some(v) = le32(mem, site) {
                        let v = v.wrapping_add(delta as u32);
                        mem[site..site + 4].copy_from_slice(&v.to_le_bytes());
                    }
                }
                10 => {
                    if let Some(v) = le64(mem, site) {
                        let v = v.wrapping_add(delta);
                        mem[site..site + 8].copy_from_slice(&v.to_le_bytes());
                    }
                }
                _ => {}
            }
        }
        block += size as usize;
    }
    true
}

/// Compare the code of `dump`, a memory-layout image, with `original`, the
/// program as a file.
pub fn compare(original: &[u8], dump: &[u8]) -> Result<Fidelity, &'static str> {
    let opos = Pe::parse(original).ok_or("the original does not parse")?;
    let dpos = Pe::parse(dump).ok_or("the dump does not parse")?;
    let (Some(oo), Some(dopt)) = (&opos.optional, &dpos.optional) else {
        return Err("no optional header");
    };
    let mut mem = memory_image(original, &opos).ok_or("the original cannot be laid out")?;
    let section = opos
        .section_index(oo.entry_point)
        .ok_or("the entry point is in no section")?;
    let s = &opos.sections[section];
    let len = if s.virtual_size != 0 {
        s.raw_size.min(s.virtual_size)
    } else {
        s.raw_size
    } as usize;
    let at = s.virtual_address as usize;
    if len == 0 || at + len > mem.len() {
        return Err("the entry point's section holds no data");
    }

    let moved = dopt.image_base != oo.image_base;
    let rebased = moved && rebase(&mut mem, &opos, dopt.image_base.wrapping_sub(oo.image_base));

    let mut skip = vec![0u8; len];
    let mark = |skip: &mut [u8], ranges: &[(usize, usize)], flag: u8| {
        for &(start, n) in ranges {
            let (from, to) = (start.max(at), start.saturating_add(n).min(at + len));
            if from < to {
                for b in &mut skip[from - at..to - at] {
                    *b = (*b).max(flag);
                }
            }
        }
    };
    let mut slots = Vec::new();
    for (n, (pe, image)) in [(&opos, mem.as_slice()), (&dpos, dump)]
        .into_iter()
        .enumerate()
    {
        let found = imports(pe, image);
        mark(&mut skip, &found.names, 1);
        mark(&mut skip, &found.tables, 2);
        if n == 0 {
            slots = found.slots;
        }
    }

    // An operand of the original that is the address of one of its slots,
    // where the dump has another address of its image: the import was moved.
    let base = if rebased {
        dopt.image_base
    } else {
        oo.image_base
    };
    let in_slots = |word: u32| {
        let rva = u64::from(word).wrapping_sub(base) as usize;
        slots.iter().any(|&(s, n)| (s..s + n).contains(&rva))
    };
    let in_image = |word: u32| u64::from(word).wrapping_sub(base) < u64::from(dopt.size_of_image);
    for i in 0..len {
        if skip[i] != 0 || dump.get(at + i) == Some(&mem[at + i]) {
            continue;
        }
        for w in at + i.saturating_sub(3)..=at + i {
            let (Some(was), Some(now)) = (le32(&mem, w), le32(dump, w)) else {
                continue;
            };
            if w + 4 > at + len {
                continue;
            }
            let free = skip[w - at..w - at + 4].iter().all(|&f| f == 0);
            if free && was != now && in_slots(was) && in_image(now) {
                skip[w - at..w - at + 4].fill(3);
                break;
            }
        }
    }

    let (mut differing, mut names, mut references, mut ignored) = (0, 0, 0, 0);
    let mut runs: Vec<(u32, usize)> = Vec::new();
    // Whether the previous byte differs, and whether its run is in `runs`.
    let (mut in_run, mut kept) = (false, false);
    for (i, &flag) in skip.iter().enumerate() {
        if flag == 2 {
            ignored += 1;
            in_run = false;
        } else if dump.get(at + i) == Some(&mem[at + i]) {
            in_run = false;
        } else if flag == 1 || flag == 3 {
            if flag == 1 {
                names += 1;
            } else {
                references += 1;
            }
            in_run = false;
        } else {
            differing += 1;
            if !in_run {
                (in_run, kept) = (true, runs.len() < RUNS_KEPT);
                if kept {
                    runs.push(((at + i) as u32, 0));
                }
            }
            if let (true, Some(run)) = (kept, runs.last_mut()) {
                run.1 += 1;
            }
        }
    }
    let verdict = match (differing, names + references) {
        (0, 0) => Verdict::Match,
        (0, _) => Verdict::MatchExceptImports,
        _ => Verdict::Differs,
    };
    Ok(Fidelity {
        verdict,
        compared: len,
        ignored,
        differing,
        names,
        references,
        runs,
        rebased,
        base_differs_unrelocatable: moved && !rebased,
        entry_same: dopt.entry_point == oo.entry_point,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u32 = 0x40_0000;
    const TEXT: usize = 0x1000;

    fn put(d: &mut [u8], at: usize, v: &[u8]) {
        d[at..at + v.len()].copy_from_slice(v);
    }

    /// A PE32 file: `.text` at 0x1000 (file offset 0x200) holding code up to
    /// 0x1100 and the import tables from there (one library, `k.dll`, one
    /// function, `Fn`), and `.reloc` at 0x2000. The dword at 0x1004 is an
    /// address in the image; with `relocate` the relocations list it.
    fn original(relocate: bool) -> Vec<u8> {
        let mut d = vec![0u8; 0x800];
        put(&mut d, 0, b"MZ");
        put(&mut d, 0x3c, &0x40u32.to_le_bytes());
        put(&mut d, 0x40, b"PE\0\0");
        put(&mut d, 0x44, &0x14cu16.to_le_bytes());
        put(&mut d, 0x46, &2u16.to_le_bytes());
        put(&mut d, 0x54, &0xe0u16.to_le_bytes());
        let opt = 0x58;
        put(&mut d, opt, &0x10bu16.to_le_bytes());
        put(&mut d, opt + 0x10, &(TEXT as u32).to_le_bytes());
        put(&mut d, opt + 0x1c, &BASE.to_le_bytes());
        put(&mut d, opt + 0x20, &0x1000u32.to_le_bytes());
        put(&mut d, opt + 0x24, &0x200u32.to_le_bytes());
        put(&mut d, opt + 0x38, &0x3000u32.to_le_bytes());
        put(&mut d, opt + 0x3c, &0x200u32.to_le_bytes());
        put(&mut d, opt + 0x5c, &16u32.to_le_bytes());
        // Directories: imports at 0x1100, relocations at 0x2000.
        put(&mut d, opt + 0x60 + 8, &0x1100u32.to_le_bytes());
        put(&mut d, opt + 0x60 + 12, &0x28u32.to_le_bytes());
        if relocate {
            put(&mut d, opt + 0x60 + 5 * 8, &0x2000u32.to_le_bytes());
            put(&mut d, opt + 0x60 + 5 * 8 + 4, &12u32.to_le_bytes());
        }
        let table = opt + 0xe0;
        for (i, (name, va, raw, size)) in [
            (&b".text"[..], TEXT, 0x200, 0x400),
            (&b".reloc"[..], 0x2000, 0x600, 0x200),
        ]
        .into_iter()
        .enumerate()
        {
            let s = table + i * 40;
            put(&mut d, s, name);
            put(&mut d, s + 8, &(size as u32).to_le_bytes());
            put(&mut d, s + 12, &(va as u32).to_le_bytes());
            put(&mut d, s + 16, &(size as u32).to_le_bytes());
            put(&mut d, s + 20, &(raw as u32).to_le_bytes());
        }
        for (i, b) in d[0x200..0x300].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7) | 0x80;
        }
        put(&mut d, 0x204, &(BASE + 0x1000).to_le_bytes());
        // `call [slot]` at 0x1020: the operand is the address of the slot at
        // 0x1160, in the address table.
        put(&mut d, 0x220, &[0xff, 0x15]);
        put(&mut d, 0x222, &(BASE + 0x1160).to_le_bytes());
        // Import descriptor, lookup and address tables, names: at 0x1100.
        let i = 0x300;
        put(&mut d, i, &0x1140u32.to_le_bytes());
        put(&mut d, i + 12, &0x1180u32.to_le_bytes());
        put(&mut d, i + 16, &0x1160u32.to_le_bytes());
        put(&mut d, i + 0x40, &0x11a0u32.to_le_bytes());
        put(&mut d, i + 0x60, &0x11a0u32.to_le_bytes());
        put(&mut d, i + 0x80, b"k.dll\0");
        put(&mut d, i + 0xa0, b"\0\0Fn\0");
        if relocate {
            // One block for page 0x1000: a HIGHLOW at offset 4, and padding.
            put(&mut d, 0x600, &0x1000u32.to_le_bytes());
            put(&mut d, 0x604, &12u32.to_le_bytes());
            put(&mut d, 0x608, &(0x3000u16 | 4).to_le_bytes());
        }
        d
    }

    /// The dump of `file`: its memory image, with `edit` applied, as a debugger
    /// would write it.
    fn dump_of(file: &[u8], edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let pe = Pe::parse(file).unwrap();
        let mut mem = memory_image(file, &pe).unwrap();
        edit(&mut mem);
        mem
    }

    #[test]
    fn the_loaders_bytes_are_left_out_and_any_other_difference_is_found() {
        let file = original(false);
        let same = dump_of(&file, |_| {});
        let f = compare(&file, &same).unwrap();
        assert_eq!(f.verdict, Verdict::Match);
        assert!(f.ignored > 0, "the import tables are left out");

        // The loader fills the address table; the lookup table and the names
        // are the file's.
        let filled = dump_of(&file, |m| put(m, 0x1160, &0x7700_0000u32.to_le_bytes()));
        assert_eq!(compare(&file, &filled).unwrap().verdict, Verdict::Match);

        let renamed = dump_of(&file, |m| m[0x11a2] = b'G');
        let f = compare(&file, &renamed).unwrap();
        assert_eq!((f.verdict, f.names), (Verdict::MatchExceptImports, 1));

        // The address table moved and the call follows it; an operand that
        // leaves the image is not that.
        let followed = dump_of(&file, |m| put(m, 0x1022, &(BASE + 0x1200).to_le_bytes()));
        let f = compare(&file, &followed).unwrap();
        assert_eq!((f.verdict, f.references), (Verdict::MatchExceptImports, 2));
        let stray = dump_of(&file, |m| put(m, 0x1022, &0x7700_0000u32.to_le_bytes()));
        assert_eq!(compare(&file, &stray).unwrap().verdict, Verdict::Differs);

        let wrong = dump_of(&file, |m| m[TEXT + 0x10] ^= 1);
        let f = compare(&file, &wrong).unwrap();
        assert_eq!(f.verdict, Verdict::Differs);
        assert_eq!(f.runs, vec![(0x1010, 1)]);

        let short = &same[..TEXT + 0x100];
        assert_eq!(compare(&file, short).unwrap().verdict, Verdict::Differs);
    }

    #[test]
    fn a_dump_at_another_base_is_compared_with_the_original_relocated() {
        let file = original(true);
        let moved = dump_of(&file, |m| {
            put(m, 0x58 + 0x1c, &0x50_0000u32.to_le_bytes());
            put(m, TEXT + 4, &(0x50_0000u32 + 0x1000).to_le_bytes());
        });
        let f = compare(&file, &moved).unwrap();
        assert_eq!(f.verdict, Verdict::Match);
        assert!(f.rebased);

        // The same dump against an original that cannot be relocated.
        let fixed = original(false);
        let f = compare(&fixed, &moved).unwrap();
        assert_eq!(f.verdict, Verdict::Differs);
        assert!(f.base_differs_unrelocatable);
    }
}
