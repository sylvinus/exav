//! The import table of a PE: its descriptors up to the first that names no
//! library, and what the thunks of each name.
//!
//! What a check makes of the table is the check's own: clamscan and yara-x
//! read the same table and list different things from it. The table is
//! read by an RVA map the caller passes in, as the references do not all map
//! an RVA the same way (see [`Reading`](super::Reading)).

use super::{DataDirectory, Unread, until_nul};

/// The import table of a PE as the file holds it.
#[derive(Default)]
pub struct Imports<'a> {
    /// The size the import data directory says the descriptors take.
    pub dir_size: u32,
    /// The file offset where the directory, so sized, ends.
    pub dir_end: u64,
    /// Every descriptor before the null one that could be read, including
    /// those that import nothing.
    pub libraries: Vec<Library<'a>>,
    /// Whether a descriptor that the size of the directory leaves room for
    /// could not be read, and is not in `libraries`. What is in them is read;
    /// the table as a whole is not.
    pub fault: bool,
    /// Whether the directory starts at or past the end of the bytes read, so
    /// that no descriptor could be.
    pub past_end: bool,
    /// The memory the libraries and their functions take, as [`LIBRARY_COST`]
    /// and [`FUNCTION_COST`] count it.
    pub spent: usize,
}

/// A descriptor of the import table and what its thunks name.
pub struct Library<'a> {
    /// Where its descriptor is in the directory, from 0.
    pub index: usize,
    /// Its name, up to [`MAX_LIBRARY_NAME`] bytes: one that long is not
    /// finished.
    pub name: &'a [u8],
    /// Whether the descriptor has neither a lookup table nor an address table.
    /// clamscan hashes such a library as one function it cannot read; yara-x
    /// ends the table there.
    pub tableless: bool,
    pub functions: Vec<Function<'a>>,
}

/// An entry of a thunk table.
pub enum Function<'a> {
    /// A hint/name entry: the name, up to [`MAX_FUNCTION_NAME`] bytes, and
    /// the offset in the object of the entry.
    Named { name: &'a [u8], at: usize },
    /// An import by ordinal: the low 16 bits of the thunk, and whether other
    /// bits of it below the flag are set.
    Ordinal { number: u16, high_bits: bool },
    /// A thunk that names nothing that can be read: an entry which maps to no
    /// section or to a place the object does not reach, or a descriptor with
    /// no table.
    Unread,
}

/// The most bytes read of a library's name, and of a function's: yara-x's
/// limits. The checks that cut shorter do so themselves.
pub const MAX_LIBRARY_NAME: usize = 512;
pub const MAX_FUNCTION_NAME: usize = 1024;

/// Estimates of the memory a parse of the tables makes, in bytes, to charge
/// against what the caller allows: a library of the import table, and a
/// function it lists.
pub const LIBRARY_COST: usize = size_of::<Library<'static>>();
pub const FUNCTION_COST: usize = size_of::<Function<'static>>();

/// The import table of the PE: its descriptors up to the first that names no
/// library, and what the thunks of each name.
///
/// Read as clamscan, libyara and yara-x all read it:
/// - the end is a descriptor with no name; one with no address table does not
///   end it, and neither does one with no lookup table or whose lookup table
///   maps nowhere (the address table is read then);
/// - the address table need not map when the lookup table does;
/// - a table of thunks ends at a null thunk or at the end of the object;
/// - a thunk that names an entry which maps nowhere, or to the end of the
///   object or past it, is kept as [`Function::Unread`]: clamscan hashes it,
///   libyara and yara-x do not list it;
/// - a name is read as the bytes the file holds, whatever they are.
///
/// A directory that maps nowhere is [`Unread::Malformed`]. In a descriptor
/// that the size of the directory leaves room for (the null one apart), a
/// library name or tables that map nowhere leave the descriptor out and set
/// [`Imports::fault`]: what the other descriptors list is read, and the table
/// as a whole is not. The same fault in a descriptor past that size is skipped
/// without a trace, as libyara skips it and clamscan does not read it (a packer
/// that sizes the directory for its one descriptor leaves other bytes after
/// it).
///
/// `offset` maps an RVA to a file offset. `room` bounds the memory the table
/// takes: every descriptor lists a thunk table, and any number of descriptors
/// can point at the same long one, so a table of a few kilobytes comes to
/// gigabytes. The table is walked twice. The first walk counts the memory the
/// second would keep, and stops with [`Unread::TooLarge`] when it passes
/// `room`, before anything is allocated; the second keeps it, in vectors of the
/// sizes counted.
pub fn read<'a>(
    data: &'a [u8],
    dir: DataDirectory,
    offset: &dyn Fn(u32) -> Option<usize>,
    is_64: bool,
    room: usize,
) -> Result<Imports<'a>, Unread> {
    let at = offset(dir.address).ok_or(Unread::Malformed)?;
    let walk = Walk {
        data,
        at,
        dir_size: dir.size,
        offset,
        is_64,
        room,
    };
    let counted = walk.over(None)?;
    let mut imports = Imports {
        dir_size: dir.size,
        dir_end: u64::try_from(at)
            .unwrap_or(u64::MAX)
            .saturating_add(u64::from(dir.size)),
        libraries: Vec::with_capacity(counted.libraries),
        fault: false,
        past_end: at >= data.len(),
        spent: counted.spent,
    };
    walk.over(Some(&mut imports))?;
    Ok(imports)
}

/// What a pass over the descriptors counted.
struct Counted {
    libraries: usize,
    spent: usize,
}

/// The import descriptors of a table, for [`read`] to pass over.
struct Walk<'d, 'f> {
    data: &'d [u8],
    /// Where the first descriptor is in `data`.
    at: usize,
    /// The size the directory says the descriptors take.
    dir_size: u32,
    offset: &'f dyn Fn(u32) -> Option<usize>,
    is_64: bool,
    room: usize,
}

impl<'d> Walk<'d, '_> {
    /// One pass over the descriptors, counting the memory they take and
    /// stopping when it passes `room`. With `keep`, it also reads the
    /// libraries into it (and whether one was left out), by the same steps: a
    /// table that fits the count is kept whole.
    fn over(&self, mut keep: Option<&mut Imports<'d>>) -> Result<Counted, Unread> {
        const DESCRIPTOR: usize = 20;
        let (mut at, mut spent, mut libraries) = (self.at, 0usize, 0usize);
        let width = if self.is_64 { 8 } else { 4 };
        let mut fault = false;
        for index in 0.. {
            // Whether the descriptor is one of those the size in the header
            // leaves room for, besides the null one that ends them.
            let covered =
                (index as u64) < u64::from(self.dir_size.saturating_sub(1) / DESCRIPTOR as u32);
            let Some(d) = self
                .data
                .get(at..)
                .and_then(|rest| rest.first_chunk::<DESCRIPTOR>())
            else {
                fault |= covered;
                break;
            };
            let word = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
            let (lookup, name, address) = (word(0), word(12), word(16));
            if name == 0 {
                break;
            }
            spent = spent.saturating_add(LIBRARY_COST);
            if spent > self.room {
                return Err(Unread::TooLarge);
            }
            match locate_library(self.data, self.offset, width, (lookup, name, address)) {
                Some(found) => {
                    spent =
                        spent.saturating_add(found.functions(width).saturating_mul(FUNCTION_COST));
                    if spent > self.room {
                        return Err(Unread::TooLarge);
                    }
                    libraries += 1;
                    if let Some(imports) = keep.as_deref_mut() {
                        imports.libraries.push(Library {
                            index,
                            name: found.name,
                            tableless: found.tableless,
                            functions: read_functions(self.data, self.offset, width, &found),
                        });
                    }
                }
                None => fault |= covered,
            }
            at = at.saturating_add(DESCRIPTOR);
        }
        if let Some(imports) = keep {
            imports.fault = fault;
        }
        Ok(Counted { libraries, spent })
    }
}

/// A descriptor's library and where its thunks are.
struct Located<'a> {
    name: &'a [u8],
    /// Whether it has neither a lookup table nor an address table.
    tableless: bool,
    /// The thunks, up to the null one that ends them or the end of the object;
    /// `None` for a library that has one function that cannot be read.
    thunks: Option<&'a [u8]>,
}

impl Located<'_> {
    /// How many functions it lists.
    fn functions(&self, width: usize) -> usize {
        self.thunks.map_or(1, |thunks| thunks.len() / width)
    }
}

/// The library a descriptor names and where its thunks are: the lookup table is
/// read, or the address table when there is no lookup table or it maps
/// nowhere. `None` if the name or both tables map nowhere. A lookup table that
/// maps nowhere with no address table to fall back to is a function that
/// cannot be read, as a descriptor with no table at all is: clamscan hashes
/// both as an empty name.
fn locate_library<'a>(
    data: &'a [u8],
    offset: &dyn Fn(u32) -> Option<usize>,
    width: usize,
    (lookup, name, address): (u32, u32, u32),
) -> Option<Located<'a>> {
    let name = offset(name)
        .and_then(|at| data.get(at..))
        .filter(|rest| !rest.is_empty())?;
    let name = until_nul(name, MAX_LIBRARY_NAME);
    if lookup == 0 && address == 0 {
        return Some(Located {
            name,
            tableless: true,
            thunks: None,
        });
    }
    let rest = [lookup, address]
        .into_iter()
        .filter(|&rva| rva != 0)
        .find_map(|rva| offset(rva).and_then(|at| data.get(at..)));
    let Some(rest) = rest else {
        return (address == 0).then_some(Located {
            name,
            tableless: false,
            thunks: None,
        });
    };
    let count = rest
        .chunks_exact(width)
        .position(|thunk| thunk.iter().all(|&b| b == 0))
        .unwrap_or(rest.len() / width);
    Some(Located {
        name,
        tableless: false,
        thunks: Some(&rest[..count * width]),
    })
}

/// The functions a located library's thunks name.
fn read_functions<'a>(
    data: &'a [u8],
    offset: &dyn Fn(u32) -> Option<usize>,
    width: usize,
    found: &Located<'a>,
) -> Vec<Function<'a>> {
    let Some(thunks) = found.thunks else {
        // clamscan hashes the library with a function it cannot read.
        return vec![Function::Unread];
    };
    let flag = 1u64 << (8 * width - 1);
    thunks
        .chunks_exact(width)
        .map(|chunk| {
            let thunk = chunk
                .iter()
                .rev()
                .fold(0u64, |all, &b| all << 8 | u64::from(b));
            if thunk & flag != 0 {
                return Function::Ordinal {
                    number: thunk as u16,
                    high_bits: thunk & !0xffff != flag,
                };
            }
            match u32::try_from(thunk)
                .ok()
                .and_then(offset)
                .and_then(|at| data.get(at..))
            {
                Some(entry) if !entry.is_empty() => Function::Named {
                    name: entry
                        .get(2..)
                        .map_or(&[][..], |name| until_nul(name, MAX_FUNCTION_NAME)),
                    at: data.len() - entry.len(),
                },
                _ => Function::Unread,
            }
        })
        .collect()
}
