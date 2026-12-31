//! The pictures already decoded, kept to be drawn again.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Weak};

use vello_cpu::Pixmap;

use super::Gap;
use super::scene::Window;

/// A decoded picture, or why there is none.
#[derive(Clone)]
#[doc(hidden)]
pub enum Held {
    Pixels {
        pixmap: Arc<Pixmap>,
        opaque: bool,
        /// What the pixels leave out.
        gap: Option<Gap>,
    },
    Refused(Gap),
}

impl Held {
    fn bytes(&self) -> u64 {
        match self {
            Self::Pixels { pixmap, .. } => pixmap.data_as_u8_slice().len() as u64,
            Self::Refused(_) => 0,
        }
    }

    #[doc(hidden)]
    pub fn gap(&self) -> Option<Gap> {
        match self {
            Self::Pixels { gap, .. } => *gap,
            Self::Refused(gap) => Some(*gap),
        }
    }
}

/// A picture of a scene, at a size and place between pixels.
#[doc(hidden)]
pub type Key = (usize, u32, u32, Window);

/// A picture known on every page of its file, at a size and place.
type FileKey = (u128, u32, u32, Window);

/// The pictures of a file that the cache of some page still holds, so that
/// another page with one of them does not decode it again. It keeps none
/// itself.
#[derive(Default)]
#[doc(hidden)]
pub struct Shared {
    held: HashMap<FileKey, (Weak<Pixmap>, bool, Option<Gap>)>,
    /// The entries at which those no page holds are next taken out.
    prune_at: usize,
}

/// The pictures of a page decoded so far, so that its tiles do not decode a
/// picture again each.
#[derive(Default)]
#[doc(hidden)]
pub struct Cache {
    /// The most recently used last.
    held: Vec<(Key, Held)>,
    bytes: u64,
    /// Those of the other pages of the file.
    shared: Option<Rc<RefCell<Shared>>>,
}

impl Cache {
    #[cfg(feature = "pdf")]
    #[doc(hidden)]
    pub fn share(&mut self, shared: Rc<RefCell<Shared>>) {
        self.shared = Some(shared);
    }

    /// The picture `file` names at `want`, if another page has it.
    #[doc(hidden)]
    pub fn elsewhere(&self, file: u128, want: (u32, u32), window: Window) -> Option<Held> {
        let shared = self.shared.as_ref()?.borrow();
        let (pixmap, opaque, gap) = shared.held.get(&(file, want.0, want.1, window))?;
        Some(Held::Pixels {
            pixmap: pixmap.upgrade()?,
            opaque: *opaque,
            gap: *gap,
        })
    }

    /// Lets other pages find `picture`. One cut by the time is each page's own.
    #[doc(hidden)]
    pub fn offer(&self, file: u128, want: (u32, u32), window: Window, picture: &Held) {
        let (
            Some(shared),
            Held::Pixels {
                pixmap,
                opaque,
                gap,
            },
        ) = (&self.shared, picture)
        else {
            return;
        };
        if *gap == Some(Gap::Time) {
            return;
        }
        let mut shared = shared.borrow_mut();
        if shared.held.len() >= shared.prune_at {
            shared.held.retain(|_, held| held.0.strong_count() > 0);
            shared.prune_at = (shared.held.len() * 2).max(64);
        }
        let entry = (Arc::downgrade(pixmap), *opaque, *gap);
        shared.held.insert((file, want.0, want.1, window), entry);
    }

    #[doc(hidden)]
    pub fn get(&mut self, key: Key) -> Option<Held> {
        let at = self.held.iter().position(|(k, _)| *k == key)?;
        let entry = self.held.remove(at);
        let found = entry.1.clone();
        self.held.push(entry);
        Some(found)
    }

    /// Keeps `picture`, dropping the least recently used ones over `max`
    /// bytes. The one just put stays whatever its size: the next tile is likely
    /// to show it.
    #[doc(hidden)]
    pub fn put(&mut self, key: Key, picture: Held, max: Option<u64>) {
        self.bytes += picture.bytes();
        self.held.push((key, picture));
        while max.is_some_and(|max| self.bytes > max) && self.held.len() > 1 {
            self.bytes -= self.held.remove(0).1.bytes();
        }
    }

    #[cfg(feature = "pdf")]
    #[doc(hidden)]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use kurbo::{Affine, Rect};

    use super::super::scene::{Blend, NONE, Op, PictureSource, Pixels, Scene, Style, Window};
    use super::super::{Deadline, DrawLimits, View, draw};
    use super::Gap;

    struct Counted(Rc<Cell<u32>>);

    impl PictureSource for Counted {
        fn size(&self) -> (u32, u32) {
            (2, 2)
        }

        fn decode(
            &self,
            want: (u32, u32),
            _: Window,
            _: &DrawLimits,
            _: Deadline,
        ) -> Result<Pixels, Gap> {
            self.0.set(self.0.get() + 1);
            Ok(Pixels {
                width: want.0,
                height: want.1,
                data: vec![255; (want.0 * want.1 * 4) as usize],
                opaque: true,
                gap: Some(Gap::Picture),
                coarse: false,
            })
        }
    }

    #[test]
    fn a_picture_is_decoded_once_a_size() {
        let count = Rc::new(Cell::new(0));
        let mut scene = Scene::new([10.0, 10.0]);
        scene.pictures.push(Rc::new(Counted(count.clone())));
        scene.ops.push(Op::Picture {
            picture: 0,
            paint: NONE,
            to: Affine::scale(5.0).into(),
            interpolate: false,
            bounds: Rect::new(0.0, 0.0, 10.0, 10.0).into(),
            style: Style {
                blend: Blend::Normal,
                mask: NONE,
                layer: NONE,
            },
        });
        let limits = DrawLimits::default();
        let at = |scale| {
            let view = View::page(scene.size, scale);
            draw(&scene, &view, &limits, &|| false).unwrap().gaps
        };
        // The gap of a picture kept is said each time.
        assert_eq!(at(1.0), [Gap::Picture]);
        assert_eq!(at(1.0), [Gap::Picture]);
        assert_eq!(count.get(), 1);
        // Larger than the picture: its own size, which is what is kept.
        assert_eq!(at(3.0), [Gap::Picture]);
        assert_eq!(count.get(), 1);
        at(0.1);
        assert_eq!(count.get(), 2);
    }

    /// A picture another page of its file has too.
    #[cfg(feature = "pdf")]
    struct Named(Rc<Cell<u32>>);

    #[cfg(feature = "pdf")]
    impl PictureSource for Named {
        fn size(&self) -> (u32, u32) {
            (2, 2)
        }

        fn decode(
            &self,
            want: (u32, u32),
            _: Window,
            _: &DrawLimits,
            _: Deadline,
        ) -> Result<Pixels, Gap> {
            self.0.set(self.0.get() + 1);
            Ok(Pixels {
                width: want.0,
                height: want.1,
                data: vec![255; (want.0 * want.1 * 4) as usize],
                opaque: true,
                gap: None,
                coarse: false,
            })
        }

        fn file_key(&self) -> Option<u128> {
            Some(7)
        }
    }

    #[cfg(feature = "pdf")]
    #[test]
    fn a_picture_another_page_holds_is_not_decoded_again() {
        let count = Rc::new(Cell::new(0));
        let shared = Rc::<std::cell::RefCell<super::Shared>>::default();
        let page = || {
            let mut scene = Scene::new([10.0, 10.0]);
            scene.pictures.push(Rc::new(Named(count.clone())));
            scene.ops.push(Op::Picture {
                picture: 0,
                paint: NONE,
                to: Affine::scale(5.0).into(),
                interpolate: false,
                bounds: Rect::new(0.0, 0.0, 10.0, 10.0).into(),
                style: Style {
                    blend: Blend::Normal,
                    mask: NONE,
                    layer: NONE,
                },
            });
            scene.share_pictures(shared.clone());
            scene
        };
        let drawn = |scene: &Scene<'_>| {
            let view = View::page(scene.size, 1.0);
            draw(scene, &view, &DrawLimits::default(), &|| false).unwrap()
        };
        let (first, second) = (page(), page());
        let pixels = drawn(&first).pixels;
        assert_eq!(drawn(&second).pixels, pixels);
        assert_eq!(count.get(), 1);
        // With no page left that holds it, it is decoded again.
        drop((first, second));
        drawn(&page());
        assert_eq!(count.get(), 2);
    }

    /// A picture that takes longer than the page may.
    struct Slow(Rc<Cell<u32>>);

    impl PictureSource for Slow {
        fn size(&self) -> (u32, u32) {
            (2, 2)
        }

        fn decode(
            &self,
            want: (u32, u32),
            _: Window,
            _: &DrawLimits,
            _: Deadline,
        ) -> Result<Pixels, Gap> {
            self.0.set(self.0.get() + 1);
            std::thread::sleep(std::time::Duration::from_millis(20));
            Ok(Pixels {
                width: want.0,
                height: want.1,
                data: vec![255; (want.0 * want.1 * 4) as usize],
                opaque: true,
                gap: None,
                coarse: false,
            })
        }
    }

    #[test]
    fn the_time_limit_cuts_a_page_between_its_operations() {
        let count = Rc::new(Cell::new(0));
        let mut scene = Scene::new([10.0, 10.0]);
        for picture in 0..100 {
            scene.pictures.push(Rc::new(Slow(count.clone())));
            scene.ops.push(Op::Picture {
                picture,
                paint: NONE,
                to: Affine::scale(5.0).into(),
                interpolate: false,
                bounds: Rect::new(0.0, 0.0, 10.0, 10.0).into(),
                style: Style {
                    blend: Blend::Normal,
                    mask: NONE,
                    layer: NONE,
                },
            });
        }
        let limits = DrawLimits {
            max_page_time: Some(std::time::Duration::from_millis(10)),
            ..DrawLimits::default()
        };
        let view = View::page(scene.size, 1.0);
        let drawn = draw(&scene, &view, &limits, &|| false).unwrap();
        assert_eq!(drawn.gaps, [Gap::Time]);
        // The clock is not read for each, but it is read.
        assert!(count.get() < 100, "{} decoded", count.get());
    }

    /// A picture that had no time left.
    struct Late(Rc<Cell<u32>>);

    impl PictureSource for Late {
        fn size(&self) -> (u32, u32) {
            (2, 2)
        }

        fn decode(
            &self,
            _: (u32, u32),
            _: Window,
            _: &DrawLimits,
            _: Deadline,
        ) -> Result<Pixels, Gap> {
            self.0.set(self.0.get() + 1);
            Err(Gap::Time)
        }
    }

    #[test]
    fn a_picture_that_had_no_time_is_decoded_again() {
        let count = Rc::new(Cell::new(0));
        let mut scene = Scene::new([10.0, 10.0]);
        scene.pictures.push(Rc::new(Late(count.clone())));
        scene.ops.push(Op::Picture {
            picture: 0,
            paint: NONE,
            to: Affine::scale(5.0).into(),
            interpolate: false,
            bounds: Rect::new(0.0, 0.0, 10.0, 10.0).into(),
            style: Style {
                blend: Blend::Normal,
                mask: NONE,
                layer: NONE,
            },
        });
        let view = View::page(scene.size, 1.0);
        for tries in 1..=2 {
            let drawn = draw(&scene, &view, &DrawLimits::default(), &|| false).unwrap();
            assert_eq!(drawn.gaps, [Gap::Time]);
            assert_eq!(count.get(), tries);
        }
    }
}
