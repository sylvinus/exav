//! The export table of a PE, read as yara-x reads it: one export per entry of
//! the address table, named when the name tables say so.

use super::imports::MAX_FUNCTION_NAME;
use super::{DataDirectory, RvaMap, Unread, until_nul};

/// The memory an export takes, with its entries in the three tables that list
/// it, as an estimate in bytes to charge against what the caller allows.
pub const EXPORT_COST: usize = 128;

/// An exported function.
pub struct Export<'a> {
    /// The ordinal base of the directory plus the index in the address table.
    pub ordinal: u32,
    pub rva: u32,
    /// Where `rva` is in the object.
    pub offset: Option<usize>,
    /// The name, up to [`MAX_FUNCTION_NAME`] bytes, if the name tables give
    /// one that is UTF-8.
    pub name: Option<&'a str>,
    /// For an address inside the export directory: the string it points to
    /// (`DLL.name` or `DLL.#ordinal`), read as the name is.
    pub forwarder: Option<&'a str>,
}

/// The string at `rva`: up to [`MAX_FUNCTION_NAME`] bytes, ending at a NUL or
/// at the end of the object. `None` if it maps nowhere, is not in the object,
/// or is not UTF-8.
fn string_at<'a>(data: &'a [u8], map: &RvaMap, rva: u32) -> Option<&'a str> {
    let rest = data
        .get(map.offset(rva)?..)
        .filter(|rest| !rest.is_empty())?;
    std::str::from_utf8(until_nul(rest, MAX_FUNCTION_NAME)).ok()
}

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// The functions the export directory `dir` lists, in the order of the address
/// table. The tables are read as far as the object goes, and addresses map as
/// `map` says (yara-x's, for what `pe.exports()` lists).
///
/// The address table sets the functions, with no cap on their number but the
/// room: the first name in the ordinal table that points at an entry names it,
/// and a function with no name is one by ordinal. A directory at RVA 0 or with
/// no address table lists nothing. The name pointer table must lie whole in
/// the object, or there are no names.
///
/// `room` is the memory the caller allows. The tables are sized by the counts in
/// the directory, which a table cannot hold more of than the object has room
/// for: a count that would take more is [`Unread::TooLarge`], and one past the
/// size of the object [`Unread::Malformed`], as is a directory that maps
/// nowhere or runs off the object.
pub fn read<'a>(
    data: &'a [u8],
    dir: DataDirectory,
    map: &RvaMap,
    room: usize,
) -> Result<Vec<Export<'a>>, Unread> {
    if dir.address == 0 {
        return Ok(Vec::new());
    }
    let header = map
        .offset(dir.address)
        .and_then(|at| data.get(at..)?.get(..40))
        .ok_or(Unread::Malformed)?;
    let (base, functions, names) = (
        le32(header, 16),
        le32(header, 20) as usize,
        le32(header, 24) as usize,
    );
    if functions
        .max(names)
        .min(data.len() / 2)
        .saturating_mul(EXPORT_COST)
        > room
    {
        return Err(Unread::TooLarge);
    }
    if functions.max(names) > data.len() {
        return Err(Unread::Malformed);
    }
    let table = |rva: u32| {
        map.offset(rva)
            .and_then(|at| data.get(at..))
            .unwrap_or_default()
    };

    let addresses = table(le32(header, 28));
    let name_rvas = Some(table(le32(header, 32)))
        .filter(|table| table.len() / 4 >= names)
        .map_or(&[][..], |table| &table[..names * 4]);
    let ordinals = table(le32(header, 36));

    // The index in the address table of each name, by position in the name
    // table; the first name of a function names it.
    let mut named = vec![None; functions.min(1 << 16)];
    for (position, ordinal) in ordinals.as_chunks::<2>().0.iter().take(names).enumerate() {
        if let Some(slot) = named.get_mut(usize::from(u16::from_le_bytes(*ordinal)))
            && slot.is_none()
        {
            *slot = Some(position);
        }
    }

    let listed = u64::from(dir.address)..u64::from(dir.address) + u64::from(dir.size);
    let mut exports = Vec::with_capacity(functions.min(addresses.len() / 4));
    for (i, address) in addresses
        .as_chunks::<4>()
        .0
        .iter()
        .take(functions)
        .enumerate()
    {
        let Some(ordinal) = u32::try_from(i).ok().and_then(|i| base.checked_add(i)) else {
            break;
        };
        let rva = le32(address, 0);
        let name = named
            .get(i)
            .copied()
            .flatten()
            .and_then(|position| name_rvas.as_chunks::<4>().0.get(position))
            .and_then(|name| string_at(data, map, le32(name, 0)));
        exports.push(Export {
            ordinal,
            rva,
            offset: map.offset(rva),
            name,
            forwarder: listed
                .contains(&u64::from(rva))
                .then(|| string_at(data, map, rva))
                .flatten(),
        });
    }
    Ok(exports)
}
