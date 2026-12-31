// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Embedded media table and image-resolution aliases.

use std::borrow::Cow;
use std::sync::Arc;

use base64::Engine as _;
use indexmap::IndexMap;
use exav_render_ooxml::ooxml_opc::{MAX_TOTAL_UNCOMPRESSED_BYTES, RetainedPackage};
use serde::{Deserialize, Serialize};

use crate::docx_parse::relationships::RelationshipMap;

pub type MediaMap = IndexMap<String, Arc<MediaFile>>;

/// How a [`MediaTable`] token starts: `media:{n}` names its `n`th part.
pub const MEDIA_TOKEN_PREFIX: &str = "media:";

/// The token naming a [`MediaTable`]'s `index`th part.
pub fn media_token(index: usize) -> String {
    format!("{MEDIA_TOKEN_PREFIX}{index}")
}

/// The part index `token` names, when it is a `media:{n}` token in its one
/// spelling.
pub fn media_token_index(token: &str) -> Option<usize> {
    let digits = token.strip_prefix(MEDIA_TOKEN_PREFIX)?;
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    canonical.then(|| digits.parse().ok()).flatten()
}

/// Bytes read to tell whether [`display_form`] replaces a part.
const SNIFFED_BYTES: usize = 64;

/// The `word/media/` parts of a retained package in archive order, the
/// `n`th of which a `media:{n}` token names. An image part stays compressed
/// in the package until read, and its `data:` URL is built only when asked
/// for. Parts browsers cannot decode are transcoded when the table is built,
/// with the warnings [`build_media_map_with_warnings`] reports.
#[derive(Clone, Debug)]
pub struct MediaTable {
    package: RetainedPackage,
    parts: Arc<[MediaPart]>,
    warnings: Arc<[String]>,
}

#[derive(Debug)]
struct MediaPart {
    path: String,
    position: usize,
    size: u64,
    /// An image, which no parser reads as markup and so need not inflate
    /// with the package.
    image: bool,
    mime_type: &'static str,
    display: Option<Vec<u8>>,
}

impl MediaTable {
    /// The retained archive containing this media.
    pub fn retained_package(&self) -> &RetainedPackage {
        &self.package
    }

    /// The media of `package`. The images it leaves compressed must fit the
    /// container budget by their declared sizes.
    pub fn new(package: RetainedPackage) -> Result<Self, String> {
        let scan = MediaScan::new(package, MAX_TOTAL_UNCOMPRESSED_BYTES)?;
        let total = scan
            .parts
            .iter()
            .filter(|part| part.transcode && !part.metafile)
            .fold(scan.images, |total, part| total.saturating_add(part.size));
        if total > MAX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(budget_exceeded());
        }
        let mut parts = scan
            .parts
            .iter()
            .filter(|part| part.transcode && !part.metafile)
            .map(|part| {
                scan.package
                    .read(part.position)
                    .map(|bytes| (part.path.clone(), bytes))
            })
            .collect::<Result<Vec<_>, String>>()?;
        scan.finish(&mut parts)
    }

    pub fn len(&self) -> usize {
        self.parts.len()
    }

    /// The size of what [`MediaTable::bytes`] gives, without reading it.
    pub fn byte_len(&self, index: usize) -> Option<u64> {
        let part = self.parts.get(index)?;
        Some(match &part.display {
            Some(display) => display.len() as u64,
            None => part.size,
        })
    }

    /// The package path of the `index`th part.
    pub fn path(&self, index: usize) -> Option<&str> {
        self.parts.get(index).map(|part| part.path.as_str())
    }

    /// The `index`th part as displayed: its transcode, or its inflated bytes.
    pub fn bytes(&self, index: usize) -> Result<Cow<'_, [u8]>, String> {
        let part = self
            .parts
            .get(index)
            .ok_or_else(|| format!("no media part {index}"))?;
        match &part.display {
            Some(display) => Ok(Cow::Borrowed(display)),
            None => self.package.read(part.position).map(Cow::Owned),
        }
    }

    /// The length of [`MediaTable::data_url`] for the `index`th part, from its
    /// transcode or declared size, without reading the part.
    pub fn data_url_len(&self, index: usize) -> Option<usize> {
        let part = self.parts.get(index)?;
        let bytes = match &part.display {
            Some(display) => display.len(),
            None => usize::try_from(part.size).ok()?,
        };
        let encoded = base64::encoded_len(bytes, true)?;
        Some("data:;base64,".len() + part.mime_type.len() + encoded)
    }

    /// The `data:` URL [`build_media_map`] gives the `index`th part.
    pub fn data_url(&self, index: usize) -> Result<String, String> {
        let bytes = self.bytes(index)?;
        let mime_type = self.parts[index].mime_type;
        let encoded = base64::encoded_len(bytes.len(), true).unwrap_or(0);
        let mut url = String::with_capacity("data:;base64,".len() + mime_type.len() + encoded);
        url.push_str("data:");
        url.push_str(mime_type);
        url.push_str(";base64,");
        base64::engine::general_purpose::STANDARD.encode_string(&bytes, &mut url);
        Ok(url)
    }

    /// One warning per part that could not be transcoded for display.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The media map image resolution reads, each part's token standing
    /// where [`build_media_map`] puts its `data:` URL.
    pub fn media_map(&self) -> MediaMap {
        let mut media = MediaMap::new();
        for (index, part) in self.parts.iter().enumerate() {
            let file = Arc::new(MediaFile {
                path: part.path.clone(),
                filename: Some(
                    part.path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&part.path)
                        .to_owned(),
                ),
                mime_type: part.mime_type.to_owned(),
                base64: String::new(),
                data_url: media_token(index),
            });
            media.insert(part.path.clone(), Arc::clone(&file));
            if let Some(normalized) = part.path.strip_prefix("word/") {
                media.insert(normalized.to_owned(), file);
            }
        }
        media
    }
}

/// Media metadata and the budget reserved for images kept compressed.
pub(crate) struct MediaScan {
    package: RetainedPackage,
    parts: Vec<ScannedPart>,
    budget: u64,
    images: u64,
}

struct ScannedPart {
    path: String,
    position: usize,
    size: u64,
    image: bool,
    transcode: bool,
    metafile: bool,
}

impl MediaScan {
    /// Fails when compressed images' declared sizes exceed `budget`.
    pub(crate) fn new(package: RetainedPackage, budget: u64) -> Result<Self, String> {
        let budget = budget.min(MAX_TOTAL_UNCOMPRESSED_BYTES);
        let mut parts = Vec::new();
        let mut images = 0_u64;
        for (position, (path, size)) in package.parts().enumerate() {
            if !is_media_path(path) {
                continue;
            }
            let mime_type = media_mime_type(path);
            let prefix = match package.read_prefix(position, SNIFFED_BYTES) {
                Ok(prefix) => prefix,
                Err(_) if metafile_transcode(&[], mime_type) => Vec::new(),
                Err(_) => {
                    exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
                    continue;
                }
            };
            let metafile = metafile_transcode(&prefix, mime_type);
            let image = is_image(&prefix) || metafile;
            let transcode = transcodes(&prefix, mime_type);
            if image && (!transcode || metafile) {
                images = images.saturating_add(size);
                if images > budget {
                    return Err(format!("inflated size exceeds {budget} bytes"));
                }
            }
            parts.push(ScannedPart {
                path: path.to_owned(),
                position,
                size,
                image,
                transcode,
                metafile,
            });
        }
        Ok(Self {
            package,
            parts,
            budget,
            images,
        })
    }

    /// Whether the image at `path` stays compressed during extraction.
    pub(crate) fn keeps_compressed(&self, path: &str) -> bool {
        self.parts
            .iter()
            .any(|part| part.image && (!part.transcode || part.metafile) && part.path == path)
    }

    /// What the images left compressed leave of the budget.
    pub(crate) fn remaining_budget(&self) -> u64 {
        self.budget - self.images
    }

    /// Moves transcode inputs from the bounded extraction into the table.
    pub(crate) fn finish(
        self,
        inflated: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<MediaTable, String> {
        let package = self.package;
        let mut warnings = Vec::new();
        let mut budget = DisplayBudget::default();
        let parts = self
            .parts
            .into_iter()
            .map(|part| {
                let mime_type = media_mime_type(&part.path);
                let data = if part.metafile {
                    match package.read(part.position) {
                        Ok(data) => Some(data),
                        Err(error) => {
                            warnings.push(format!(
                                "Metafile image {} could not be read for display: {error}",
                                part.path
                            ));
                            None
                        }
                    }
                } else if part.transcode {
                    let index = inflated
                        .iter()
                        .position(|(path, _)| path == &part.path)
                        .ok_or_else(|| format!("missing inflated media part {}", part.path))?;
                    Some(inflated.remove(index).1)
                } else {
                    None
                };
                let (mime_type, display) = if let Some(data) = data {
                    let (display, mime_type, warning) =
                        display_form(&data, mime_type, &part.path, &mut budget);
                    warnings.extend(warning);
                    let display = match display {
                        Cow::Owned(display) => display,
                        Cow::Borrowed(_) => data,
                    };
                    (mime_type, Some(display))
                } else {
                    (mime_type, None)
                };
                Ok(MediaPart {
                    path: part.path,
                    position: part.position,
                    size: part.size,
                    image: part.image,
                    mime_type,
                    display,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(MediaTable {
            package,
            parts: parts.into(),
            warnings: warnings.into(),
        })
    }
}

fn budget_exceeded() -> String {
    format!("inflated size exceeds {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes")
}

/// Whether `prefix` starts an image format a media part may hold.
fn is_image(prefix: &[u8]) -> bool {
    prefix.starts_with(b"\x89PNG\r\n\x1a\n")
        || prefix.starts_with(&[0xff, 0xd8, 0xff])
        || prefix.starts_with(b"GIF8")
        || prefix.starts_with(b"BM")
        || (prefix.starts_with(b"RIFF") && prefix.get(8..12) == Some(b"WEBP"))
        || matches!(
            prefix.first_chunk::<4>(),
            Some(b"II\x2a\x00" | b"MM\x00\x2a")
        )
        || prefix.starts_with(b"II\xbc")
        || (prefix.starts_with(&[1, 0, 0, 0]) && prefix.get(40..44) == Some(b" EMF"))
        || prefix.starts_with(&[0xd7, 0xcd, 0xc6, 0x9a])
}

fn is_media_path(path: &str) -> bool {
    path.to_ascii_lowercase().starts_with("word/media/")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaFile {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub mime_type: String,
    pub base64: String,
    pub data_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedImageData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

/// Media map plus one warning per part that could not be transcoded for display.
pub fn build_media_map_with_warnings(parts: &[(String, Vec<u8>)]) -> (MediaMap, Vec<String>) {
    let mut media = MediaMap::new();
    let mut warnings = Vec::new();
    let mut budget = DisplayBudget::default();
    for (path, data) in parts {
        if !is_media_path(path) {
            continue;
        }
        let filename = path.rsplit('/').next().unwrap_or(path).to_owned();
        let (data, mime_type, warning) =
            display_form(data, media_mime_type(path), path, &mut budget);
        warnings.extend(warning);
        let mime_type = mime_type.to_owned();
        let base64 = base64::engine::general_purpose::STANDARD.encode(&data);
        let file = Arc::new(MediaFile {
            path: path.clone(),
            filename: Some(filename),
            mime_type: mime_type.clone(),
            data_url: format!("data:{mime_type};base64,{base64}"),
            base64,
        });
        media.insert(path.clone(), Arc::clone(&file));
        if let Some(normalized) = path.strip_prefix("word/") {
            media.insert(normalized.to_owned(), file);
        }
    }
    (media, warnings)
}

pub fn resolve_image_data(
    relationship_id: &str,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
) -> ResolvedImageData {
    if relationship_id.is_empty() {
        return ResolvedImageData::default();
    }
    let Some(relationship) = relationships.and_then(|map| map.get(relationship_id)) else {
        return ResolvedImageData::default();
    };
    if relationship.target.is_empty() {
        return ResolvedImageData::default();
    }
    let target = &relationship.target;
    let normalized = normalize_media_path(target);
    let filename = target.rsplit('/').next().map(str::to_owned);
    if let Some(media) = media {
        for candidate in [
            normalized,
            target.trim_start_matches('/').to_owned(),
            format!("word/{}", target.trim_start_matches('/')),
        ] {
            if let Some(file) = find_case_insensitive(media, &candidate) {
                return ResolvedImageData {
                    src: Some(if file.data_url.is_empty() {
                        file.base64.clone()
                    } else {
                        file.data_url.clone()
                    }),
                    mime_type: Some(file.mime_type.clone()),
                    filename,
                };
            }
        }
    }
    ResolvedImageData {
        src: None,
        mime_type: Some(media_mime_type(target).to_owned()),
        filename,
    }
}

fn transcodes(prefix: &[u8], mime_type: &str) -> bool {
    #[cfg(any())]
    if is_tiff(prefix) {
        return true;
    }
    metafile_transcode(prefix, mime_type)
}

fn metafile_transcode(prefix: &[u8], mime_type: &str) -> bool {
    #[cfg(any())]
    if is_tiff(prefix) {
        return false;
    }
    #[cfg(any())]
    if exav_render_ooxml::ooxml_metafile::is_metafile(prefix)
        || (matches!(mime_type, "image/x-emf" | "image/x-wmf") && !is_browser_image(prefix))
    {
        return true;
    }
    let _ = (prefix, mime_type);
    false
}

/// The copy of a media part the renderer paints: formats browsers cannot
/// decode get a transcode, with a warning when that fails. Save reads the
/// untouched package part, so the original bytes still round-trip.
fn display_form<'a>(
    data: &'a [u8],
    mime_type: &'static str,
    path: &str,
    budget: &mut DisplayBudget,
) -> (Cow<'a, [u8]>, &'static str, Option<String>) {
    #[cfg(any())]
    if is_tiff(data) {
        return tiff_display_form(data, mime_type, path, budget);
    }
    #[cfg(any())]
    if exav_render_ooxml::ooxml_metafile::is_metafile(data)
        || (matches!(mime_type, "image/x-emf" | "image/x-wmf") && !is_browser_image(data))
    {
        return metafile_display_form(data, mime_type, path, budget);
    }
    let _ = (path, &budget);
    (Cow::Borrowed(data), mime_type, None)
}

/// One document's cumulative metafile display allowances.
#[derive(Debug)]
#[cfg_attr(not(any()), allow(dead_code))]
struct DisplayBudget {
    #[cfg(any())]
    tiff_pixels: u64,
    metafile_bytes: usize,
    svg_bytes: usize,
    #[cfg(any())]
    replay: exav_render_ooxml::ooxml_metafile::ReplayBudget,
}

impl Default for DisplayBudget {
    fn default() -> Self {
        Self {
            #[cfg(any())]
            tiff_pixels: 8 * exav_render_ooxml::ooxml_drawingml::media::MAX_IMAGE_PIXELS,
            metafile_bytes: 64 * 1024 * 1024,
            svg_bytes: 64 * 1024 * 1024,
            #[cfg(any())]
            replay: {
                let picture = exav_render_ooxml::ooxml_metafile::ReplayBudget::default();
                exav_render_ooxml::ooxml_metafile::ReplayBudget {
                    work: 4 * picture.work,
                    pixels: 4 * picture.pixels,
                }
            },
        }
    }
}

pub fn media_mime_type(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "emf" => "image/x-emf",
        "wmf" => "image/x-wmf",
        _ => "application/octet-stream",
    }
}

fn normalize_media_path(path: &str) -> String {
    let path = path.trim_start_matches('/');
    if path.starts_with("media/") {
        format!("word/{path}")
    } else if path.starts_with("word/") {
        path.to_owned()
    } else {
        format!("word/{path}")
    }
}

fn find_case_insensitive<'a>(media: &'a MediaMap, path: &str) -> Option<&'a MediaFile> {
    media
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(path))
        .map(|(_, file)| &**file)
}

