//! The "PowerPoint Document" stream of a presentation ([MS-PPT]): records
//! ([`super::officeart`] reads their header), and in them the storage of
//! every object a slide embeds.

use super::officeart::Walk;

/// `RT_ExternalOleObjectStg` ([MS-PPT] 2.10.34): an embedded object's compound
/// file. Its instance says how the body holds it: 0, stored as it is; 1, a
/// `u32` of the size inflated and a zlib stream.
pub const EXTERNAL_OLE_OBJECT_STG: u16 = 0x1011;

/// The body of an `RT_ExternalOleObjectStg` record.
pub struct Storage<'a> {
    /// How the body holds the object.
    pub instance: u16,
    /// The body, cut to the stream where the record runs past it.
    pub body: &'a [u8],
    /// Whether the stream ended before the record did.
    pub cut: bool,
}

/// The embedded objects of a PowerPoint stream, wherever they are in its record
/// tree: containers are entered, so a record nested at any depth is reached,
/// and where a container says it ends does not matter.
pub fn external_storages(stream: &[u8]) -> impl Iterator<Item = Storage<'_>> {
    Walk::new(stream)
        .filter(|r| r.typ == EXTERNAL_OLE_OBJECT_STG && !r.is_container())
        .map(|r| Storage {
            instance: r.inst,
            body: r.data,
            cut: r.is_cut(),
        })
}

#[cfg(test)]
mod tests {
    use super::super::officeart::build::{container, rec};
    use super::*;

    #[test]
    fn storages_are_found_at_any_depth_and_cut_ones_say_so() {
        let inner = container(0x03EE, 0, &[rec(0, 1, EXTERNAL_OLE_OBJECT_STG, b"zz")]);
        let mut stream = container(0x03E8, 0, &[rec(0, 0, 0x0FA0, b"x"), inner]);
        stream.extend(rec(0, 0, EXTERNAL_OLE_OBJECT_STG, b"stored"));
        // A container of that type is not a storage.
        stream.extend(container(EXTERNAL_OLE_OBJECT_STG, 0, &[]));
        let found: Vec<_> = external_storages(&stream)
            .map(|s| (s.instance, s.body.to_vec(), s.cut))
            .collect();
        assert_eq!(
            found,
            [(1, b"zz".to_vec(), false), (0, b"stored".to_vec(), false)]
        );
        // The last record runs past the end of the stream.
        let cut = [
            &stream[..],
            &rec(0, 0, EXTERNAL_OLE_OBJECT_STG, b"abcdef")[..12],
        ]
        .concat();
        let last = external_storages(&cut).last().unwrap();
        assert_eq!((last.body, last.cut), (&b"abcd"[..], true));
    }
}
