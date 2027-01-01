//! The bodies an offset pins to a few places in an object, checked there
//! rather than looked for everywhere.
//!
//! A subsignature written `0:000000` or `EP+0:0000...` can only match where
//! its offset says, but its anchor, a few zero bytes, occurs throughout any
//! executable: looked for by the sweep, it was most of the anchor hits of a
//! PE, each rejected by the offset check. Such a body is instead checked at
//! the starts its offset allows once the object's length and layout are
//! known: a table lookup of the bytes where its anchor would be, per group of
//! bodies sharing an offset, or for the few whose window is wide, a search of
//! that window for the anchor.

use memchr::memmem::Finder;

use crate::byte_source::ByteSource;
use crate::pe::PeLayout;

use super::{start_set, Body, Elem, Offset, OffsetKind, Prefix, StartSet, FOLD};

/// Widest window of starts a pinned body may have: past it the sweep's one
/// pass over the object costs less than the searches.
const MAX_WINDOW: u64 = 4096;

/// Widest window checked a start at a time; wider ones are searched.
const MAX_STEPPED: u64 = 64;

/// Bodies sharing one offset, keyed by where their anchor sits past a start
/// and its first two bytes, folded.
#[derive(serde::Serialize, serde::Deserialize)]
struct Group {
    offset: Offset,
    /// Every distinct distance from a start to an anchor, ascending. Derived,
    /// not stored.
    #[serde(skip)]
    dists: Vec<u32>,
    /// `(distance, key, body)`, sorted.
    entries: Vec<(u32, u16, u32)>,
}

/// A group whose offset counts from one end of the object, with the numbers
/// the walk needs inline.
struct Slot {
    n: u64,
    shift: u64,
    /// [`target_bit`] of every body of the group.
    targets: u32,
    group: u32,
}

/// The bit of a body's `target` in a set of targets. Targets past the last bit
/// share it: no object type takes them.
pub(super) fn target_bit(target: u8) -> u32 {
    1 << target.min(31)
}

/// The pinned bodies of an engine.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Pins {
    groups: Vec<Group>,
    /// Bodies whose window is too wide to step through: each searched for
    /// its anchor in it.
    wide: Vec<u32>,
    /// Whether any is case-insensitive, so verifying it reads the object
    /// lowercased. Derived, not stored.
    #[serde(skip)]
    nocase: bool,
    /// The groups at an absolute offset, by offset. Derived, not stored, like
    /// the three below.
    #[serde(skip)]
    abs: Vec<Slot>,
    /// The groups at an offset from the end, by distance from it.
    #[serde(skip)]
    eof: Vec<Slot>,
    /// The groups whose offset needs a layout, as `(targets, group)`.
    #[serde(skip)]
    laid: Vec<(u32, u32)>,
    /// The search for the anchor of each of `wide`, lowercased when
    /// case-insensitive.
    #[serde(skip)]
    finders: Vec<Finder<'static>>,
}

/// Whether `body` is pinned, and where its anchor sits past its start.
fn pinned(body: &Body) -> Option<(u64, u32)> {
    let Offset::Constrained(k) = &body.offset else {
        return None;
    };
    let shift = match **k {
        OffsetKind::Abs { shift, .. }
        | OffsetKind::Eof { shift, .. }
        | OffsetKind::Ep { shift, .. }
        | OffsetKind::Sec { shift, .. }
        | OffsetKind::SecLast { shift, .. } => shift,
        OffsetKind::SecIn { .. } | OffsetKind::VersionInfo => return None,
    };
    let dist = match body.prefix {
        Prefix::Fixed { len, .. } => len,
        Prefix::Floating { .. } => 0,
        Prefix::Internal { .. } => return None,
    };
    (shift <= MAX_WINDOW).then_some((shift, dist))
}

/// The anchor of `body`, which [`pinned`] took.
fn anchor(body: &Body) -> &[u8] {
    match &body.elems.as_deref().unwrap_or_default()[body.prefix.anchor_idx() as usize] {
        Elem::Bytes(b) => b,
        _ => unreachable!("an anchor is a literal"),
    }
}

fn key(a: &[u8]) -> u16 {
    u16::from_le_bytes([FOLD[a[0] as usize], FOLD[a[1] as usize]])
}

impl Pins {
    /// Take the pinned bodies out of `bodies`' anchoring: `true` for each one
    /// taken, which the anchor index then leaves out. A
    /// pure literal gets its anchor back as its pattern, since nothing else
    /// will hold it.
    pub(super) fn take(bodies: &mut [Body], anchors: impl Fn(usize) -> Vec<u8>) -> (Pins, Vec<bool>) {
        let mut pins = Pins::default();
        let mut taken = vec![false; bodies.len()];
        let mut by_offset: std::collections::BTreeMap<Offset, usize> = Default::default();
        #[cfg(test)]
        if super::tests::NO_PINS.get() {
            return (pins, taken);
        }
        for (id, body) in bodies.iter_mut().enumerate() {
            let Some((shift, dist)) = pinned(body) else {
                continue;
            };
            if body.elems.is_none() {
                body.elems = Some(vec![Elem::Bytes(anchors(id))]);
                body.prefix = Prefix::Fixed { anchor_idx: 0, len: 0 };
            }
            taken[id] = true;
            if shift > MAX_STEPPED {
                pins.wide.push(id as u32);
                continue;
            }
            let g = *by_offset.entry(body.offset.clone()).or_insert_with(|| {
                pins.groups.push(Group {
                    offset: body.offset.clone(),
                    dists: Vec::new(),
                    entries: Vec::new(),
                });
                pins.groups.len() - 1
            });
            pins.groups[g].entries.push((dist, key(anchor(body)), id as u32));
        }
        pins.derive(bodies);
        (pins, taken)
    }

    /// What is derived from the stored pins and `bodies`.
    fn derive(&mut self, bodies: &[Body]) {
        for g in &mut self.groups {
            g.entries.sort_unstable();
            g.dists = g.entries.iter().map(|e| e.0).collect();
            g.dists.dedup();
        }
        let nocase = self.bodies().any(|b| bodies[b as usize].nocase);
        self.nocase = nocase;
        (self.abs, self.eof, self.laid) = Default::default();
        for (g, group) in self.groups.iter().enumerate() {
            let targets = group
                .entries
                .iter()
                .fold(0, |m, e| m | target_bit(bodies[e.2 as usize].target));
            let slot = |n, shift| Slot { n, shift, targets, group: g as u32 };
            match &group.offset {
                Offset::Constrained(k) => match **k {
                    OffsetKind::Abs { n, shift } => self.abs.push(slot(n, shift)),
                    OffsetKind::Eof { n, shift } => self.eof.push(slot(n, shift)),
                    _ => self.laid.push((targets, g as u32)),
                },
                Offset::Any => self.laid.push((targets, g as u32)),
            }
        }
        self.abs.sort_by_key(|s| s.n);
        self.eof.sort_by_key(|s| s.n);
        self.finders = self
            .wide
            .iter()
            .map(|&b| {
                let body = &bodies[b as usize];
                match body.nocase {
                    true => Finder::new(&anchor(body).to_ascii_lowercase()).into_owned(),
                    false => Finder::new(anchor(body)).into_owned(),
                }
            })
            .collect();
    }

    /// Note in `hits`, as `(group, body, anchor start)`, every body of group
    /// `g` whose key is in `buf` at a start of `lo..=hi`, for the targets in
    /// `allowed`.
    #[allow(clippy::too_many_arguments)]
    fn step<B: ByteSource + ?Sized>(
        &self,
        g: u32,
        lo: u64,
        hi: u64,
        bodies: &[Body],
        buf: &B,
        allowed: u32,
        hits: &mut Vec<(u32, u32, usize)>,
    ) {
        let group = &self.groups[g as usize];
        for s in lo..=hi {
            for &d in &group.dists {
                // Past what a `usize` holds there is nothing to read; cast,
                // it would wrap to a place that is.
                let Some(at) = s
                    .checked_add(d as u64)
                    .and_then(|at| usize::try_from(at).ok())
                else {
                    continue;
                };
                let w = buf.window(at, 2);
                if w.len() < 2 {
                    continue;
                }
                let k = key(&w);
                let from = group.entries.partition_point(|e| (e.0, e.1) < (d, k));
                for &(_, _, b) in group.entries[from..].iter().take_while(|e| (e.0, e.1) == (d, k)) {
                    if allowed & target_bit(bodies[b as usize].target) != 0 {
                        hits.push((g, b, at));
                    }
                }
            }
        }
    }

    /// Every pinned body.
    pub(super) fn bodies(&self) -> impl Iterator<Item = u32> + '_ {
        self.groups.iter().flat_map(|g| g.entries.iter().map(|e| e.2)).chain(self.wide.iter().copied())
    }

    pub(super) fn any_nocase(&self) -> bool {
        self.nocase
    }

    /// Pins as read from a database, checked against `bodies`: every stored
    /// body is one, pinned, with a literal anchor of two bytes or more, and
    /// stored where [`Self::take`] puts it.
    pub(super) fn load(mut self, bodies: &[Body]) -> Option<Pins> {
        let at = |b: u32| {
            let body = bodies.get(b as usize)?;
            let (shift, dist) = pinned(body)?;
            let a = body.elems.as_deref()?.get(body.prefix.anchor_idx() as usize)?;
            matches!(a, Elem::Bytes(a) if a.len() >= 2).then_some((body, shift, dist))
        };
        let grouped = self.groups.iter().all(|g| {
            g.entries.iter().all(|&(d, k, b)| {
                at(b).is_some_and(|(body, shift, dist)| {
                    shift <= MAX_STEPPED && dist == d && body.offset == g.offset && key(anchor(body)) == k
                })
            })
        });
        if !grouped || !self.wide.iter().all(|&b| at(b).is_some_and(|(_, shift, _)| shift > MAX_STEPPED)) {
            return None;
        }
        self.derive(bodies);
        Some(self)
    }

    /// Hand `f` every place a pinned body of `bodies` could match in `buf`,
    /// as `(body, anchor start)`, for the bodies of the targets in `allowed`:
    /// its anchor's first two bytes are there, or for a wide window, the whole
    /// anchor. Groups come in the order they are stored in. `lower` is `buf`
    /// lowercased. `false` when `f` asks to stop. Out of line: inlined into
    /// the walk, its loops are slower.
    #[inline(never)]
    pub(super) fn visit<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
        &self,
        bodies: &[Body],
        buf: &B,
        lower: &L,
        layout: Option<&PeLayout>,
        allowed: u32,
        f: &mut dyn FnMut(usize, usize) -> bool,
    ) -> bool {
        let len = buf.len() as u64;
        let mut hits = Vec::new();
        for s in self.abs.iter().take_while(|s| s.n <= len) {
            if s.targets & allowed != 0 {
                let hi = s.n.saturating_add(s.shift).min(len);
                self.step(s.group, s.n, hi, bodies, buf, allowed, &mut hits);
            }
        }
        for s in self.eof.iter().take_while(|s| s.n <= len) {
            if s.targets & allowed != 0 {
                let lo = len - s.n;
                let hi = lo.saturating_add(s.shift).min(len);
                self.step(s.group, lo, hi, bodies, buf, allowed, &mut hits);
            }
        }
        if layout.is_some() {
            for &(targets, g) in &self.laid {
                if targets & allowed == 0 {
                    continue;
                }
                let offset = &self.groups[g as usize].offset;
                if let Some(StartSet::Range(lo, hi)) = start_set(offset, len, layout) {
                    self.step(g, lo, hi.min(len), bodies, buf, allowed, &mut hits);
                }
            }
        }
        // The first hit handed over names the verdict: keep the stored order
        // of the groups. Stable, so a group's hits stay as found.
        hits.sort_by_key(|h| h.0);
        for (_, b, at) in hits {
            if !f(b as usize, at) {
                return false;
            }
        }
        for (&b, finder) in self.wide.iter().zip(&self.finders) {
            let body = &bodies[b as usize];
            if allowed & target_bit(body.target) == 0 {
                continue;
            }
            let Some(StartSet::Range(lo, hi)) = start_set(&body.offset, len, layout) else {
                continue;
            };
            let dist = pinned(body).map_or(0, |(_, d)| d) as u64;
            let a = anchor(body);
            let from = lo.saturating_add(dist);
            let to = hi.saturating_add(dist).saturating_add(a.len() as u64).min(len);
            if from >= to {
                continue;
            }
            let (from_u, n) = (from as usize, (to - from) as usize);
            let w = match body.nocase {
                true => lower.window(from_u, n),
                false => buf.window(from_u, n),
            };
            // Every occurrence, overlapping ones included: in a run, each
            // start is a match of its own.
            let mut p = 0;
            while let Some(q) = finder.find(&w[p..]) {
                if !f(b as usize, from as usize + p + q) {
                    return false;
                }
                p += q + 1;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::{EngineBuilder, SigEngine};
    use super::*;
    use crate::filetype::FileType;

    /// A pinned body of each kind of offset matches where it says, up to the
    /// last bytes of the object, whatever groups lie past the end, and only in
    /// an object of its target.
    #[test]
    fn a_pin_of_each_offset_kind_matches() {
        let mut b = EngineBuilder::new();
        b.add_ndb(
            "P.Past:0:500:aaaaaaaa\n\
             P.PastEof:0:EOF-500:aaaaaaaa\n\
             P.Abs:0:60:41414141\n\
             P.Eof:0:EOF-4:42424242\n\
             P.Ep:1:EP+2:43434343\n\
             P.Sec:1:S0+1:44444444\n\
             P.Last:1:SL+0:45454545\n\
             P.MixPe:1:5:46464646\n\
             P.MixAny:0:5:47474747",
            false,
        );
        let e = b.build();
        // The last two share a group.
        assert_eq!(e.pins.groups.len(), 8);
        let layout = PeLayout {
            entry: Some(8),
            section_rawptrs: vec![19, 30],
            ..Default::default()
        };
        let scan = |at: usize, bytes: &[u8; 4], ft| {
            let mut buf = [b'.'; 64];
            buf[at..at + 4].copy_from_slice(bytes);
            e.scan_with_layout(&buf, ft, Some(&layout), None).map(|m| m.0)
        };
        for (at, bytes, name) in [(60, b"AAAA", "P.Abs"), (60, b"BBBB", "P.Eof")] {
            assert_eq!(scan(at, bytes, FileType::Unknown).as_deref(), Some(name));
        }
        for (at, bytes, name) in [(10, b"CCCC", "P.Ep"), (20, b"DDDD", "P.Sec"), (30, b"EEEE", "P.Last")] {
            assert_eq!(scan(at, bytes, FileType::Pe).as_deref(), Some(name));
            assert_eq!(scan(at, bytes, FileType::Unknown), None);
        }
        assert_eq!(scan(5, b"FFFF", FileType::Pe).as_deref(), Some("P.MixPe"));
        assert_eq!(scan(5, b"FFFF", FileType::Unknown), None);
        assert_eq!(scan(5, b"GGGG", FileType::Unknown).as_deref(), Some("P.MixAny"));
        assert_eq!(e.scan_with_layout(&[0xaa; 64], FileType::Unknown, None, None), None);
    }

    /// Of two pinned bodies that match, the one stored first names the
    /// verdict, not the one at the lower offset.
    #[test]
    fn pins_are_reported_in_stored_order() {
        let mut b = EngineBuilder::new();
        b.add_ndb("P.Later:0:8:42424242\nP.Sooner:0:0:41414141", false);
        let found = b.build().scan(b"AAAA....BBBB", FileType::Unknown);
        assert_eq!(found.map(|m| m.0).as_deref(), Some("P.Later"));
    }

    /// The stored signature count is that of the bodies and logical signatures,
    /// after a build and after a load.
    #[test]
    fn the_signature_count_survives_a_load() {
        let mut b = EngineBuilder::new();
        b.add_ndb("C.One:0:*:616263646566\nC.Two:0:0:4d5a9000", false);
        b.add_ldb("C.Three;Target:0;0;676869", false);
        let e = b.build();
        assert_eq!(e.signature_count(), 3);
        let mut db = Vec::new();
        e.write_cache(&mut db).unwrap();
        assert_eq!(SigEngine::read_cache(&db[..], |_| Ok(())).unwrap().0.signature_count(), 3);
    }

    /// Pins read back are refused unless every entry is a pinned body, stored
    /// where [`Pins::take`] puts it.
    #[test]
    fn a_misplaced_pin_is_refused() {
        let mut b = EngineBuilder::new();
        b.add_ndb(
            "P.Abs:0:0:4d5a9000\nP.Ep:1:EP+2:e8000000\nP.Wide:0:10,500:70696e6e6564\nP.Any:0:*:616e79776865726521",
            false,
        );
        let e = b.build();
        let copy = || rmp_serde::from_slice::<Pins>(&rmp_serde::to_vec(&e.pins).unwrap()).unwrap();
        assert_eq!((copy().groups.len(), copy().wide.len()), (2, 1));
        assert!(copy().load(&e.bodies).is_some());
        let misplaced: [&dyn Fn(&mut Pins); 6] = [
            &|p: &mut Pins| p.groups[0].entries[0].0 += 1,
            &|p: &mut Pins| p.groups[0].entries[0].1 ^= 1,
            &|p: &mut Pins| p.groups[0].offset = p.groups[1].offset.clone(),
            &|p: &mut Pins| p.groups[0].entries[0].2 = 3,
            &|p: &mut Pins| p.wide.push(p.groups[0].entries[0].2),
            &|p: &mut Pins| {
                let w = p.wide.pop().unwrap();
                p.groups[0].entries.push((0, 0, w));
            },
        ];
        for (i, m) in misplaced.iter().enumerate() {
            let mut p = copy();
            m(&mut p);
            assert!(p.load(&e.bodies).is_none(), "misplacement {i}");
        }
    }
}
