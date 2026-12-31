use std::cell::RefCell;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use crate::hayro::interpret::{
    Context, InkMode, InkPass, InkSurvey, Interpretation, InterpreterCache, InterpreterSettings,
    InterpreterWarning, Keep, KeptPictures, RenderContent, StopFn, TransformExt, interpret_some,
};
use crate::hayro::predefined_cmap;
use crate::hayro::syntax::page::{Page, Pages, Resources};
use crate::hayro::syntax::{DecryptionError, LoadPdfError, Pdf};
use kurbo::{Affine, Rect};

use super::annots::{self, Forms, Use};
use super::inks;
use super::record::{self, Recorder, Sources};
use super::text::{Collector, PageText};
use crate::draw::clock::{self, Deadline};
use crate::draw::picture;
use crate::draw::scene::Inks;
use crate::draw::{DrawLimits, Gap, Scene};

/// Why a file is not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Encrypted, and the password does not open it.
    Password,
    /// Encrypted in a way the reader does not read.
    Unsupported,
    /// No page can be found in it.
    Damaged,
    /// Larger than `max_extracted_bytes`, or too damaged to rebuild within the
    /// reader's bounds.
    Limit,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Password => "the PDF is encrypted and needs a password",
            Self::Unsupported => "the PDF is encrypted in a way that is not read",
            Self::Damaged => "the PDF is damaged: no page can be read",
            Self::Limit => "the PDF is over a size limit",
        })
    }
}

impl std::error::Error for OpenError {}

/// Reads the structure of a PDF. `password` may be the user's or the owner's.
pub fn load(
    data: Vec<u8>,
    password: Option<&str>,
    limits: &DrawLimits,
) -> Result<Pdf<'static>, OpenError> {
    if limits
        .max_extracted_bytes
        .is_some_and(|max| data.len() as u64 > max)
    {
        return Err(OpenError::Limit);
    }
    let max_decoded = limits.max_buffer_bytes;
    catch_unwind(|| Pdf::new_with_password(data, password.unwrap_or(""), max_decoded))
        .map_err(|_| OpenError::Damaged)?
        .map_err(|error| match error {
            LoadPdfError::Decryption(DecryptionError::PasswordProtected) => OpenError::Password,
            LoadPdfError::Decryption(_) => OpenError::Unsupported,
            LoadPdfError::Invalid => OpenError::Damaged,
            LoadPdfError::Unread => OpenError::Limit,
        })
}

/// A scene kept, with the bytes it holds.
struct Kept<'a> {
    page: u32,
    use_: Use,
    scene: Rc<Scene<'a>>,
    bytes: u64,
}

/// An open PDF, and the scenes of the pages last asked for.
pub struct Document<'a> {
    pdf: &'a Pdf<'a>,
    /// Read once: the page tree is walked at each read.
    pages: Pages<'a>,
    limits: DrawLimits,
    cache: InterpreterCache<'a>,
    forms: Forms<'a>,
    /// The most recently used last.
    kept: RefCell<Vec<Kept<'a>>>,
    /// The pictures the scenes hold, for each other to find.
    pictures: Rc<RefCell<picture::Shared>>,
    /// What the codecs gave, for another size of a picture.
    kept_pictures: Rc<RefCell<KeptPictures>>,
    /// The pages a stream of which was cut at `max_buffer_bytes`.
    cut: RefCell<HashSet<u32>>,
}

impl<'a> Document<'a> {
    pub fn new(pdf: &'a Pdf<'a>, limits: DrawLimits) -> Self {
        let cache = InterpreterCache::new();
        // Making a context puts the bound on the document, for what is read
        // before a page is.
        let settings = InterpreterSettings {
            max_decoded: Some(limits.max_buffer_bytes.unwrap_or(u64::MAX)),
            ..InterpreterSettings::default()
        };
        Context::new(Affine::IDENTITY, Rect::ZERO, &cache, pdf.xref(), settings);
        let limits_max = limits.max_buffer_bytes;
        Self {
            pdf,
            pages: pdf.pages(),
            limits,
            cache,
            forms: Forms::new(pdf),
            kept: RefCell::new(Vec::new()),
            pictures: Rc::default(),
            kept_pictures: Rc::new(RefCell::new(KeptPictures::new(limits_max))),
            cut: RefCell::new(HashSet::new()),
        }
    }

    /// The most of what the JPEG, JPEG 2000 and JBIG2 decoders gave that is kept
    /// for drawing at another size: `max_buffer_bytes` unless this says
    /// otherwise, 0 for none, `None` for no bound. Drops the scenes kept.
    pub fn keep_pictures(&mut self, max: Option<u64>) {
        self.kept_pictures = Rc::new(RefCell::new(KeptPictures::new(max)));
        self.kept.borrow_mut().clear();
    }

    /// Gives back the pictures no page but `page` has drawn.
    pub fn forget_pictures(&self, page: u32) {
        self.kept_pictures.borrow_mut().forget(page);
    }

    /// The bytes of pictures kept, and the times one was not decoded again.
    pub fn kept_pictures(&self) -> (u64, u64) {
        let kept = self.kept_pictures.borrow();
        (kept.bytes(), kept.reused())
    }

    /// Whether the sticky notes of a page have their icon, which they do unless
    /// this says otherwise. Drops the scenes kept.
    pub fn show_notes(&mut self, shown: bool) {
        self.forms.notes = shown;
        self.kept.borrow_mut().clear();
    }

    /// Drops the scenes kept, and gives the cache the fonts are in.
    pub(super) fn forget_pages(&self) -> &InterpreterCache<'a> {
        self.kept.borrow_mut().clear();
        &self.cache
    }

    pub fn limits(&self) -> &DrawLimits {
        &self.limits
    }

    pub fn page_count(&self) -> u32 {
        u32::try_from(self.pages.count()).unwrap_or(u32::MAX)
    }

    /// Width and height of a page in points, rotation and `/UserUnit` applied.
    /// A lost page has the size of the first page read, or of US Letter.
    pub fn page_size(&self, page: u32) -> Option<[f32; 2]> {
        let page = match self.pages.shown(page as usize) {
            Some(page) => page,
            None if self.pages.is_lost(page as usize) => match self.pages.first() {
                Some(page) => page,
                None => return Some([612.0, 792.0]),
            },
            None => return None,
        };
        let (width, height) = page.render_dimensions();
        let unit = page.user_unit();
        Some([width * unit, height * unit])
    }

    /// From the page's user space to its points as shown, y down, as the six
    /// numbers `a b c d e f` of a PDF matrix.
    pub fn page_transform(&self, page: u32) -> Option<[f64; 6]> {
        if self.pages.is_lost(page as usize) {
            let height = f64::from(self.page_size(page)?[1]);
            return Some([1.0, 0.0, 0.0, -1.0, 0.0, height]);
        }
        let page = self.pages.shown(page as usize)?;
        let unit = f64::from(page.user_unit());
        Some((Affine::scale(unit) * page.initial_transform(true).to_kurbo()).as_coeffs())
    }

    /// What keeps upright an annotation whose box is `rect` (`[left, bottom,
    /// right, top]`) on a turned page, as a PDF matrix in user space. `None`
    /// on a page that is not turned.
    pub fn upright_turn(&self, page: u32, [x0, y0, x1, y1]: [f64; 4]) -> Option<[f64; 6]> {
        let page = self.pages.shown(page as usize)?;
        let turn = annots::upright(page.rotation(), Rect::new(x0, y0, x1, y1))?;
        Some(turn.as_coeffs())
    }

    /// The scene of a page, counted from 0, as it shows on a screen or in
    /// print. What it leaves out is in its gaps.
    pub fn scene(&self, page: u32, use_: Use) -> Result<Rc<Scene<'a>>, Gap> {
        let mut run = self.begin(page, use_)?;
        loop {
            if let Some(scene) = run.resume(None)? {
                return Ok(scene);
            }
        }
    }

    /// Starts a page for [`PageRun::resume`] to record a slice at a time. A
    /// scene still kept is handed out by the first call.
    pub fn begin<'d>(&'d self, page: u32, use_: Use) -> Result<PageRun<'d, 'a>, Gap> {
        let mut kept = self.kept.borrow_mut();
        let state = match kept.iter().position(|k| k.page == page && k.use_ == use_) {
            Some(at) => {
                let found = kept.remove(at);
                let scene = found.scene.clone();
                kept.push(found);
                RunState::Done(scene)
            }
            None if self.pages.is_lost(page as usize) => {
                let size = self.page_size(page).ok_or(Gap::NoSuchPage)?;
                let mut scene = Scene::new(size);
                scene.add_gap(Gap::PageLost);
                RunState::Done(Rc::new(scene))
            }
            None => {
                let survey = InkMode::Survey(Arc::default());
                let recording =
                    catch_unwind(AssertUnwindSafe(|| self.start(page, use_, None, survey)))
                        .map_err(|_| Gap::Failed)??;
                RunState::Recording(Box::new(recording))
            }
        };
        Ok(PageRun {
            document: self,
            page,
            use_,
            state,
        })
    }

    fn keep(&self, page: u32, use_: Use, scene: &Rc<Scene<'a>>, bytes: u64) {
        // A page cut by the clock may fare better another time.
        if scene.gaps.contains(&Gap::Time) {
            return;
        }
        let mut kept = self.kept.borrow_mut();
        kept.retain(|k| k.page != page || k.use_ != use_);
        kept.push(Kept {
            page,
            use_,
            scene: scene.clone(),
            bytes,
        });
        while let Some(max) = self.limits.max_scene_bytes
            && kept.len() > 1
            && kept
                .iter()
                .map(|k| k.bytes + k.scene.cached_bytes())
                .sum::<u64>()
                > max
        {
            kept.remove(0);
        }
    }

    /// The text of a page as it shows on a screen, annotations included.
    pub fn text(&self, page: u32) -> Result<PageText, Gap> {
        if self.pages.is_lost(page as usize) {
            return Ok(Collector::default().finish(vec![Gap::PageLost]));
        }
        let (scene, _, text) = catch_unwind(AssertUnwindSafe(|| {
            let text = Some(Collector::default());
            let mut recording = self.start(page, Use::Screen, text, InkMode::Off)?;
            while !self.advance(&mut recording, None) {}
            let (scene, _, bytes, text) = self.finish(recording);
            Ok((scene, bytes, text))
        }))
        .map_err(|_| Gap::Failed)??;
        // What the text shares with the drawing; a picture or blend that fails
        // takes no text away.
        let gaps = scene
            .gaps
            .iter()
            .copied()
            .filter(|gap| {
                matches!(
                    gap,
                    Gap::Time
                        | Gap::SceneSize
                        | Gap::Truncated
                        | Gap::Damaged
                        | Gap::Font
                        | Gap::Annotation
                        | Gap::Skipped
                )
            })
            .collect();
        Ok(text.unwrap_or_default().finish(gaps))
    }

    fn start<'d>(
        &'d self,
        number: u32,
        use_: Use,
        text: Option<Collector>,
        mode: InkMode,
    ) -> Result<Recording<'d, 'a>, Gap> {
        let page = self.pages.shown(number as usize).ok_or(Gap::NoSuchPage)?;
        let size = self.page_size(number).ok_or(Gap::NoSuchPage)?;
        let began = clock::now();
        let full = Arc::new(AtomicBool::new(false));
        let late = Arc::new(AtomicBool::new(false));
        let warned = Arc::new(AtomicU32::new(0));
        // When the page is out of time, in nanoseconds of the clock: set for
        // each slice from what the earlier ones left of the limit.
        let end = Arc::new(AtomicU64::new(u64::MAX));
        self.cache.make_room(self.pdf.xref());
        let mut recorder = Recorder::new(size, &self.limits, self.pdf.xref(), full.clone());
        let memory = recorder.memory();
        let stop: StopFn = {
            let full = full.clone();
            let memory = memory.clone();
            let late = late.clone();
            let end = end.clone();
            Arc::new(move || {
                let end = end.load(Ordering::Relaxed);
                if end != u64::MAX && clock::now().is_some_and(|now| nanos(now) >= end) {
                    late.store(true, Ordering::Relaxed);
                    return true;
                }
                full.load(Ordering::Relaxed) || memory.is_refused()
            })
        };
        let settings = InterpreterSettings {
            warning_sink: {
                let warned = warned.clone();
                Arc::new(move |warning| {
                    let bit = match warning {
                        InterpreterWarning::UnsupportedFont => 1,
                        InterpreterWarning::ImageDecodeFailure => 2,
                        InterpreterWarning::UnresolvedAnnotationAppearance => 4,
                        _ => 8,
                    };
                    warned.fetch_or(bit, Ordering::Relaxed);
                })
            },
            stop: Some(stop.clone()),
            cmap_resolver: Arc::new(predefined_cmap),
            // The annotations are drawn here, after the content.
            render_content: RenderContent::PAGE,
            max_decoded: Some(self.limits.max_buffer_bytes.unwrap_or(u64::MAX)),
            print: matches!(use_, Use::Print),
            memory,
            inks: mode.clone(),
            ..InterpreterSettings::default()
        };
        let to_scene = Affine::new(self.page_transform(number).ok_or(Gap::NoSuchPage)?);
        let bbox = Rect::new(0.0, 0.0, f64::from(size[0]), f64::from(size[1]));
        let mut context = Context::new(to_scene, bbox, &self.cache, self.pdf.xref(), settings);
        context.take_stream_cut();
        recorder.keep_pictures(Keep {
            pictures: self.kept_pictures.clone(),
            page: number,
        });
        recorder.text = text;
        if matches!(mode, InkMode::Survey(_)) {
            recorder.finder = Some(Box::new(inks::Finder::new(size)));
        }
        let content = Interpretation::new(page.content(), &mut context);
        self.note_cut(number, &context);
        Ok(Recording {
            page,
            resources: page.resources(),
            number,
            use_,
            context,
            recorder,
            content,
            stop,
            end,
            // Decoding the content is part of the page's time.
            spent: began
                .zip(clock::now())
                .map_or(Duration::ZERO, |(began, now)| now.saturating_sub(began)),
            late,
            warned,
            mode,
        })
    }

    /// The scene of a recording that is read to its end, with the passes of
    /// a page composited in inks, and the bytes it holds.
    fn complete(&self, mut recording: Recording<'_, 'a>) -> (Scene<'a>, u64) {
        let number = recording.number;
        let mode = std::mem::take(&mut recording.mode);
        let finder = recording.recorder.finder.take();
        let (mut scene, sources, mut bytes, _) = self.finish(recording);
        if let (InkMode::Survey(survey), Some(finder)) = (mode, finder) {
            let survey = survey.lock().unwrap_or_else(|e| e.into_inner());
            bytes = bytes.saturating_add(self.ink(number, &mut scene, sources, &survey, &finder));
            scene.bytes = bytes;
        }
        (scene, bytes)
    }

    /// Gives `scene`, the page read in RGB, its passes where inks change what
    /// is drawn, and returns the bytes they hold.
    fn ink(
        &self,
        number: u32,
        scene: &mut Scene<'a>,
        sources: Sources<'a>,
        survey: &InkSurvey,
        finder: &inks::Finder,
    ) -> u64 {
        let cmyk = self
            .pages
            .shown(number as usize)
            .is_some_and(|page| inks::cmyk_group(page))
            && !(inks::CMYK_ONLY_FOR_INKS && survey.mixed);
        let (areas, cmyk) = finder.areas(cmyk);
        if areas.is_empty() {
            return 0;
        }
        let areas: Vec<(Rect, u64)> = areas
            .into_iter()
            // With what a pixel past its edge may reach.
            .map(|area| (area, finder.inks_in(area.inflate(2.0, 2.0))))
            .collect();
        let used = areas.iter().fold(0, |used, (_, inks)| used | inks);
        // What each pass holds: with too many for the scene limit, the spots
        // are painted in their alternate spaces.
        let each = record::variant_bytes(scene);
        let held = |plan: &[[u8; 3]]| each.saturating_mul(plan.len() as u64);
        let base = scene.bytes;
        let fits = |plan: &[[u8; 3]]| {
            let whole = base.saturating_add(held(plan));
            self.limits.max_scene_bytes.is_none_or(|max| whole <= max)
        };
        let planned = |spots: usize| {
            let mut plan = inks::plan(survey, spots);
            plan.retain(|&pass| inks::painted_in(pass, used));
            plan
        };
        let mut spots = &survey.spots[..];
        let mut plan = planned(spots.len());
        if !fits(&plan) && !spots.is_empty() {
            spots = &[];
            scene.add_gap(Gap::Inks);
            plan = planned(0);
        }
        if !fits(&plan) {
            scene.add_gap(Gap::Inks);
            return 0;
        }
        let names: Vec<Vec<u8>> = spots.iter().map(|spot| spot.name.clone()).collect();
        let passes: Vec<_> = plan
            .iter()
            .map(|&inks| {
                Arc::new(InkPass {
                    inks,
                    spots: names.clone(),
                    mask: false,
                })
            })
            .collect();
        record::add_variants(scene, sources, &passes);
        let held = held(&plan);
        scene.inks = Some(Box::new(Inks {
            passes: plan,
            cmyk,
            spots: spots.iter().map(|spot| spot.appearance.clone()).collect(),
            areas,
            compose: inks::compose,
        }));
        held
    }

    /// Remembers that a stream of the page was cut: what is decoded once does
    /// not say so again.
    fn note_cut(&self, page: u32, context: &Context<'a>) {
        if context.take_stream_cut() {
            self.cut.borrow_mut().insert(page);
        }
    }

    /// Interprets for `slice`, or to the end when `None`: `true` once the
    /// content and the annotations are recorded.
    fn advance(&self, recording: &mut Recording<'_, 'a>, slice: Option<Duration>) -> bool {
        let start = clock::now();
        if let (Some(start), Some(limit)) = (start, self.limits.max_page_time) {
            let left = limit.saturating_sub(recording.spent);
            let end = nanos(start.saturating_add(left));
            recording.end.store(end, Ordering::Relaxed);
        }
        // What was cut while something else was read is not this page's.
        recording.context.take_stream_cut();
        let pause = Deadline::after(slice);
        let done = interpret_some(
            &mut recording.content,
            &recording.resources,
            &mut recording.context,
            &mut recording.recorder,
            &mut || pause.passed(),
        );
        if done {
            recording.recorder.start_annotations();
            annots::draw(
                recording.page,
                &self.forms,
                recording.use_,
                &mut recording.context,
                &mut recording.recorder,
                &*recording.stop,
            );
        }
        self.note_cut(recording.number, &recording.context);
        if let (Some(start), Some(now)) = (start, clock::now()) {
            recording.spent += now.saturating_sub(start);
        }
        done
    }

    fn finish(
        &self,
        recording: Recording<'_, 'a>,
    ) -> (Scene<'a>, Sources<'a>, u64, Option<Collector>) {
        let Recording {
            number,
            mut recorder,
            late,
            warned,
            ..
        } = recording;
        let bytes = recorder.bytes;
        let text = recorder.text.take();
        let (mut scene, sources) = recorder.finish_inkable();
        scene.share_pictures(self.pictures.clone());
        let warned = warned.load(Ordering::Relaxed);
        for (bit, gap) in [
            (1, Gap::Font),
            (2, Gap::Picture),
            (4, Gap::Annotation),
            (8, Gap::Skipped),
        ] {
            if warned & bit != 0 {
                scene.add_gap(gap);
            }
        }
        if late.load(Ordering::Relaxed) {
            scene.add_gap(Gap::Time);
        }
        if self.cut.borrow().contains(&number) {
            scene.add_gap(Gap::Truncated);
        }
        if self.pdf.read_in_part() {
            scene.add_gap(Gap::Damaged);
        }
        (scene, sources, bytes, text)
    }
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// A page part way through being recorded.
struct Recording<'d, 'a> {
    page: &'d Page<'a>,
    resources: Resources<'a>,
    number: u32,
    use_: Use,
    context: Context<'a>,
    recorder: Recorder<'a, 'd>,
    content: Interpretation<'a>,
    stop: StopFn,
    end: Arc<AtomicU64>,
    /// The time of the slices so far.
    spent: Duration,
    late: Arc<AtomicBool>,
    warned: Arc<AtomicU32>,
    mode: InkMode,
}

enum RunState<'d, 'a> {
    Recording(Box<Recording<'d, 'a>>),
    Done(Rc<Scene<'a>>),
    Failed,
}

/// A page being recorded a slice at a time: [`Document::begin`].
pub struct PageRun<'d, 'a> {
    document: &'d Document<'a>,
    page: u32,
    use_: Use,
    state: RunState<'d, 'a>,
}

impl<'a> PageRun<'_, 'a> {
    pub fn page(&self) -> u32 {
        self.page
    }

    pub fn use_(&self) -> Use {
        self.use_
    }

    /// Records until `slice` is over (`None`: to the end) and returns the
    /// scene once there is one. At least one instruction of the content is
    /// interpreted each time, and a form is one instruction. Only the time
    /// spent here counts against `max_page_time`. Without a clock a slice has
    /// no end.
    pub fn resume(&mut self, slice: Option<Duration>) -> Result<Option<Rc<Scene<'a>>>, Gap> {
        match std::mem::replace(&mut self.state, RunState::Failed) {
            RunState::Done(scene) => {
                self.state = RunState::Done(scene.clone());
                Ok(Some(scene))
            }
            RunState::Failed => Err(Gap::Failed),
            RunState::Recording(mut recording) => {
                let document = self.document;
                let (state, scene) = catch_unwind(AssertUnwindSafe(move || {
                    if !document.advance(&mut recording, slice) {
                        return (RunState::Recording(recording), None);
                    }
                    let (scene, bytes) = document.complete(*recording);
                    let scene = Rc::new(scene);
                    (RunState::Done(scene.clone()), Some((scene, bytes)))
                }))
                .map_err(|_| Gap::Failed)?;
                self.state = state;
                Ok(scene.map(|(scene, bytes)| {
                    document.keep(self.page, self.use_, &scene, bytes);
                    scene
                }))
            }
        }
    }
}
