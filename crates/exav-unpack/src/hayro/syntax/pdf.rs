#[cfg(feature = "text-pdf")]
use crate::hayro::syntax::crypto::Decryptor;
use crate::hayro::syntax::object::Object;
use crate::hayro::syntax::page::Pages;
use crate::hayro::syntax::reader::Reader;
use crate::hayro::syntax::sync::Arc;
use crate::hayro::syntax::xref::{Keying, XRef, XRefError, fallback, root_xref, sparse_xref};
use crate::hayro::syntax::{PdfData, Sparse};

pub use crate::hayro::syntax::crypto::DecryptionError;
use crate::hayro::syntax::metadata::Metadata;

/// A PDF file.
pub struct Pdf<'d> {
    xref: Arc<XRef<'d>>,
    header_version: PdfVersion,
    data: PdfData<'d>,
}

/// How far opening a file in pieces got.
pub enum SparseOpen<'d> {
    /// It opened.
    Ready(Pdf<'d>),
    /// Parts are missing: feed what [`Sparse::take_missing`] gives and ask
    /// again.
    Missing,
    /// Its tables do not check out, or it is not a PDF: read the whole file.
    Whole,
    /// It is encrypted and does not open.
    Failed(LoadPdfError),
}

/// An error that occurred while loading a PDF file.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LoadPdfError {
    /// An error occurred while processing an encrypted document.
    Decryption(DecryptionError),
    /// The PDF was invalid or could not be parsed due to some other unknown reason.
    Invalid,
    /// The cross-reference table is damaged, and its rebuild left something
    /// unread without finding what opens the document.
    Unread,
}

impl core::fmt::Display for LoadPdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decryption(_) => write!(f, "failed to decrypt PDF"),
            Self::Invalid => write!(f, "invalid PDF"),
            Self::Unread => write!(f, "damaged PDF, read in part"),
        }
    }
}

impl core::error::Error for LoadPdfError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decryption(e) => Some(e),
            Self::Invalid | Self::Unread => None,
        }
    }
}

#[allow(clippy::len_without_is_empty)]
impl<'d> Pdf<'d> {
    /// Try to read the given PDF file.
    pub fn new(data: impl Into<PdfData<'d>>) -> Result<Self, LoadPdfError> {
        Self::new_with_password(data, "", None)
    }

    /// Try to read the given PDF file with a password. A stream of it, those
    /// that open it included, decodes to at most `max_decoded` bytes (`None`:
    /// no bound).
    pub fn new_with_password(
        data: impl Into<PdfData<'d>>,
        password: &str,
        max_decoded: Option<u64>,
    ) -> Result<Self, LoadPdfError> {
        let max = max_decoded.unwrap_or(u64::MAX);
        Self::open(data.into(), &Keying::password(password.as_bytes(), max))
    }

    /// [`Self::new_with_password`] for a file that arrives in pieces: the
    /// tables and the page tree, as far as they are there.
    pub fn open_sparse(
        sparse: &Arc<Sparse>,
        password: &str,
        max_decoded: Option<u64>,
    ) -> SparseOpen<'d> {
        let misses = sparse.misses();
        let max = max_decoded.unwrap_or(u64::MAX);
        let opened = Self::read_sparse(sparse, &Keying::password(password.as_bytes(), max));
        // Whatever was made of the file with a part missing is not it.
        if sparse.misses() != misses {
            return SparseOpen::Missing;
        }
        match opened {
            _ if sparse.needs_whole() => SparseOpen::Whole,
            Ok(pdf) => SparseOpen::Ready(pdf),
            Err(Some(error)) => SparseOpen::Failed(error),
            Err(None) => SparseOpen::Whole,
        }
    }

    fn read_sparse(sparse: &Arc<Sparse>, keying: &Keying) -> Result<Self, Option<LoadPdfError>> {
        let head = sparse.range(0, HEAD);
        let xref = match sparse_xref(sparse, keying) {
            Ok(x) => x,
            Err(XRefError::Unknown) => return Err(None),
            Err(XRefError::Encryption(e)) => return Err(Some(LoadPdfError::Decryption(e))),
        };
        let xref = Arc::new(xref);
        if Pages::of(&xref).is_none() {
            return Err(None);
        }

        Ok(Self {
            xref,
            header_version: head.and_then(find_version).unwrap_or(PdfVersion::Pdf10),
            data: PdfData::from(sparse.clone()),
        })
    }

    /// Reads the file as the key of a reader that already opened it says:
    /// `None` is a plain file, whatever its trailer names. A stream decodes to
    /// at most `max_decoded` bytes.
    #[cfg(feature = "text-pdf")]
    pub(crate) fn with_decryptor(
        data: impl Into<PdfData<'d>>,
        decryptor: Option<Decryptor>,
        max_decoded: u64,
    ) -> Result<Self, LoadPdfError> {
        Self::open(data.into(), &Keying::given(decryptor, max_decoded))
    }

    fn open(data: PdfData<'d>, keying: &Keying) -> Result<Self, LoadPdfError> {
        let version = find_version(data.as_ref()).unwrap_or(PdfVersion::Pdf10);
        let xref = match root_xref(data.clone(), keying) {
            Ok(x) => x,
            Err(e) => match e {
                XRefError::Unknown => {
                    fallback(data.clone(), keying).map_err(|unbuilt| match unbuilt.encryption {
                        Some(e) => LoadPdfError::Decryption(e),
                        None if unbuilt.cut => LoadPdfError::Unread,
                        None => LoadPdfError::Invalid,
                    })?
                }
                XRefError::Encryption(e) => return Err(LoadPdfError::Decryption(e)),
            },
        };
        let xref = Arc::new(xref);

        if Pages::of(&xref).is_none() {
            let counters = xref.counters();
            return Err(if counters.rebuild_was_cut() || counters.unread() {
                LoadPdfError::Unread
            } else {
                LoadPdfError::Invalid
            });
        }

        Ok(Self {
            xref,
            header_version: version,
            data,
        })
    }

    /// Whether the cross-reference table was rebuilt without reading all of the
    /// file, or object streams or objects were left unread: objects, and pages,
    /// may be missing.
    #[cfg(feature = "text-pdf")]
    pub fn read_in_part(&self) -> bool {
        let counters = self.xref.counters();
        counters.rebuild_was_cut() || counters.unread()
    }

    /// Return the number of objects present in the PDF file.
    pub fn len(&self) -> usize {
        self.xref.len()
    }

    /// Return an iterator over all objects defined in the PDF file.
    pub fn objects(&self) -> impl IntoIterator<Item = Object<'_>> {
        self.xref.objects()
    }

    /// Return the version of the PDF file.
    pub fn version(&self) -> PdfVersion {
        self.xref
            .trailer_data()
            .version
            .unwrap_or(self.header_version)
    }

    /// Return the underlying data of the PDF file.
    pub fn data(&self) -> &PdfData<'d> {
        &self.data
    }

    /// Return the pages of the PDF file. The page tree is read at each call.
    pub fn pages(&self) -> Pages<'_> {
        Pages::of(&self.xref).unwrap_or_else(|| Pages::empty(&self.xref))
    }

    /// Return the xref of the PDF file.
    pub fn xref(&self) -> &XRef<'d> {
        &self.xref
    }

    /// Return the metadata in the document information dictionary of the document.
    pub fn metadata(&self) -> &Metadata {
        self.xref.metadata()
    }
}

/// How far into the file the header is looked for.
const HEAD: usize = 2000;

fn find_version(data: &[u8]) -> Option<PdfVersion> {
    let data = &data[..data.len().min(HEAD)];
    let mut r = Reader::new(data);

    while r.forward_tag(b"%PDF-").is_none() {
        r.read_byte()?;
    }

    PdfVersion::from_bytes(r.tail()?)
}

/// The version of a PDF document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PdfVersion {
    /// PDF 1.0.
    Pdf10,
    /// PDF 1.1.
    Pdf11,
    /// PDF 1.2.
    Pdf12,
    /// PDF 1.3.
    Pdf13,
    /// PDF 1.4.
    Pdf14,
    /// PDF 1.5.
    Pdf15,
    /// PDF 1.6.
    Pdf16,
    /// PDF 1.7.
    Pdf17,
    /// PDF 2.0.
    Pdf20,
}

impl PdfVersion {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.get(..3)? {
            b"1.0" => Some(Self::Pdf10),
            b"1.1" => Some(Self::Pdf11),
            b"1.2" => Some(Self::Pdf12),
            b"1.3" => Some(Self::Pdf13),
            b"1.4" => Some(Self::Pdf14),
            b"1.5" => Some(Self::Pdf15),
            b"1.6" => Some(Self::Pdf16),
            b"1.7" => Some(Self::Pdf17),
            b"2.0" => Some(Self::Pdf20),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::hayro::syntax::pdf::Pdf;

    #[test]
    fn issue_49() {
        let _ = Pdf::new(Vec::new());
    }

    #[test]
    fn a_catalog_written_in_the_trailer_opens() {
        let data = b"%PDF-1.\n\
            1 0 obj\n<</Kids[<</Parent 1 0 R>>]/Resources<<>>>>\n\
            trailer<</Root<</Pages 1 0 R>>>>";

        let pdf = Pdf::new(data.to_vec()).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(pdf.pages().count(), 1);
    }

    /// As pdf.js: a node of the page tree is known by its `/Kids`, and a page
    /// by having none, whatever the types say.
    #[test]
    fn a_page_under_a_node_with_a_wrong_type_is_shown() {
        for (node, page) in [
            ("/Type /Pages", "/Type /Page"),
            ("", ""),
            ("/Type /Other", "/Type /Pages"),
        ] {
            let data = format!(
                "%PDF-1.7\n\
                 1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n\
                 2 0 obj <</Type /Pages /Kids [3 0 R] /Count 1>> endobj\n\
                 3 0 obj <<{node} /Kids [4 0 R] /Count 1>> endobj\n\
                 4 0 obj <<{page} /MediaBox [0 0 10 20]>> endobj\n\
                 trailer<</Root 1 0 R>>\n%%EOF"
            );
            let pdf = Pdf::new(data.into_bytes()).expect("a PDF");
            let pages = pdf.pages();
            assert_eq!(pages.count(), 1);
            let size = pages.shown(0).unwrap().render_dimensions();
            assert_eq!(size, (10.0, 20.0), "{node} {page}");
        }
    }

    #[test]
    fn a_doubled_opening_does_not_hide_a_dictionary() {
        let data = b"%PDF-1.7\n\
            1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n\
            2 0 obj <</Type /Pages /Kids [3 0 R] /Count 1>> endobj\n\
            3 0 obj <<\n<<\n/Type /Page /MediaBox [0 0 10 20]>>\nendobj\n\
            trailer<</Root 1 0 R>>\n%%EOF";

        let pdf = Pdf::new(data.to_vec()).expect("a PDF");
        let pages = pdf.pages();
        assert_eq!(pages.count(), 1);
        assert_eq!(pages.shown(0).unwrap().render_dimensions(), (10.0, 20.0));
    }

    #[test]
    fn a_stream_written_in_a_dictionary_is_read() {
        use crate::hayro::syntax::object::{Dict, Stream};

        // Its data holds what would end a dictionary.
        let data = b"%PDF-1.7\n\
            1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n\
            2 0 obj <</Type /Pages /Kids [3 0 R] /Count 1>> endobj\n\
            3 0 obj <</Type /Page /MediaBox [0 0 10 20]\n\
            /Resources <</XObject <</A <</Length 6>>\nstream\n>> /B \nendstream\n\
            /B <</Length 2>>\nstream\nhi\nendstream >> >> >>\nendobj\n\
            trailer<</Root 1 0 R>>\n%%EOF";

        let pdf = Pdf::new(data.to_vec()).expect("a PDF");
        let pages = pdf.pages();
        let resources = pages.shown(0).unwrap().resources();
        let x_objects: &Dict<'_> = &resources.x_objects;
        let a = x_objects.get::<Stream<'_>>(b"A").expect("A");
        let b = x_objects.get::<Stream<'_>>(b"B").expect("B");
        assert_eq!(a.raw_data().as_ref(), b">> /B ");
        assert_eq!(b.raw_data().as_ref(), b"hi");
    }

    #[cfg(feature = "decrypt")]
    #[test]
    fn a_rebuilt_file_that_does_not_open_says_it_is_encrypted() {
        // No `xref` or `startxref`, so the table is rebuilt.
        let zeros = "0".repeat(64);
        let data = format!(
            "%PDF-1.7\n\
             1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
             3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n\
             4 0 obj\n<< /Filter /Standard /V 1 /R 2 /P -4 /O <{zeros}> /U <{zeros}> >>\nendobj\n\
             trailer\n<< /Root 1 0 R /Encrypt 4 0 R /ID [<00> <00>] >>\n%%EOF"
        );

        let error = Pdf::new(data.into_bytes()).err();
        assert!(matches!(error, Some(super::LoadPdfError::Decryption(_))));
    }
}
