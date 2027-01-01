//! Thumbnails: what a request asks for, what the daemon allows, and how a
//! worker's picture reaches its front. The drawing is
//! `exav_render::thumbnail`, run in a pool worker after its verdict has gone.
// Without a pool there is no worker to draw in.
#![cfg_attr(not(unix), allow(dead_code))]

use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{Value, json};

/// The box a thumbnail is asked to fit in, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Size {
    pub(crate) width: u32,
    pub(crate) height: u32,
}

impl Size {
    /// `N` (a square box) or `WxH`: decimal digits and a lower-case `x`, sides
    /// of 1 or more.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let side = |digits: &str| {
            let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
            digits.parse::<u32>().ok().filter(|&n| plain && n > 0)
        };
        let (width, height) = text.split_once('x').unwrap_or((text, text));
        Some(Self {
            width: side(width)?,
            height: side(height)?,
        })
    }
}

/// The size of a `THUMBNAIL=N|WxH` argument; `None` when the argument is not
/// that option.
pub(crate) fn option(arg: &[u8]) -> Option<Option<Size>> {
    let (name, value) = arg.split_at_checked(b"THUMBNAIL=".len())?;
    name.eq_ignore_ascii_case(b"THUMBNAIL=")
        .then(|| std::str::from_utf8(value).ok().and_then(Size::parse))
}

/// The daemon's `--thumbnail` settings. `None` is no limit.
#[derive(Debug)]
// Nothing is drawn, so little is read, without the feature.
#[cfg_attr(not(feature = "thumbnail"), allow(dead_code))]
pub(crate) struct Settings {
    /// `--max-thumbnail-secs`: the drawing of one picture.
    pub(crate) time: Option<Duration>,
    /// `--max-thumbnail-edge`.
    pub(crate) max_edge: Option<u32>,
    /// `--max-thumbnail-bytes`: the address space a drawing may add.
    pub(crate) max_bytes: Option<u64>,
    /// `--max-thumbnail-pixels`.
    pub(crate) max_pixels: Option<u64>,
    /// `--thumbnail-fonts`.
    pub(crate) fonts: Vec<PathBuf>,
}

/// Past `--max-thumbnail-secs` a worker's timer ends it, and after twice this its
/// front stops waiting: a drawing that stops by itself answers before either.
pub(crate) const GRACE: Duration = Duration::from_secs(1);

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// Offer pictures. Called before any process of the daemon is forked, so each
/// has the settings.
#[cfg_attr(not(feature = "thumbnail"), allow(dead_code))]
pub(crate) fn enable(settings: Settings) {
    let _ = SETTINGS.set(settings);
}

/// The settings when pictures are offered.
pub(crate) fn settings() -> Option<&'static Settings> {
    SETTINGS.get()
}

/// A drawn picture.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Drawn {
    pub(crate) png: Vec<u8>,
    pub(crate) width: u32,
    pub(crate) height: u32,
    /// Something of the page or drawing is missing or approximated.
    pub(crate) gaps: bool,
}

/// A picture, or the reason there is none.
pub(crate) type Picture = Result<Drawn, &'static str>;

/// Every reason an answer may give.
const REASONS: [&str; 8] = [
    "infected",
    "password",
    "unsupported",
    "timeout",
    "too-large",
    "failed",
    "disabled",
    "error",
];

#[cfg(feature = "thumbnail")]
impl Settings {
    /// The limits of one drawing.
    pub(crate) fn limits(&self) -> exav_render::thumbnail::Limits {
        let defaults = exav_render::thumbnail::Limits::default();
        let bytes = self.max_bytes.unwrap_or(u64::MAX);
        exav_render::thumbnail::Limits {
            time: self.time,
            max_edge: self.max_edge,
            max_pixels: self.max_pixels,
            max_bytes: defaults.max_bytes.map(|d| d.min(bytes)),
            max_scene_bytes: defaults.max_scene_bytes.map(|d| d.min(bytes)),
            max_input_bytes: self.max_bytes,
            ..defaults
        }
    }
}

/// Send `picture` as two parts, each a length and its bytes: what it is, then
/// the PNG, empty when there is none.
pub(crate) fn send(mut to: impl io::Write, picture: &Picture) -> io::Result<()> {
    let (about, png): (Value, &[u8]) = match picture {
        Ok(p) => (
            json!({"width": p.width, "height": p.height, "gaps": p.gaps}),
            &p.png,
        ),
        Err(reason) => (json!({"reason": reason}), &[]),
    };
    let about = about.to_string();
    for part in [about.as_bytes(), png] {
        to.write_all(&(part.len() as u64).to_be_bytes())?;
        to.write_all(part)?;
    }
    to.flush()
}

/// The longest part of a picture [`receive`] takes: the description is short,
/// and the PNG of a picture within `edge` is under its raw pixels and a margin.
fn longest(edge: Option<u32>) -> u64 {
    edge.map_or(u64::MAX, |e| {
        let e = u64::from(e);
        e.saturating_mul(e)
            .saturating_mul(5)
            .saturating_add(1 << 20)
    })
}

fn part(from: &mut impl Read, max: u64) -> io::Result<Vec<u8>> {
    let mut length = [0u8; 8];
    from.read_exact(&mut length)?;
    let length = u64::from_be_bytes(length);
    if length > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Grown as the bytes come, not reserved for what is announced.
    let mut bytes = Vec::new();
    from.by_ref().take(length).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes)
}

/// Read what [`send`] wrote. `edge` is `--max-thumbnail-edge`.
pub(crate) fn receive(from: &mut impl Read, edge: Option<u32>) -> io::Result<Picture> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let about: Value = serde_json::from_slice(&part(from, 4096)?).map_err(|_| bad())?;
    let png = part(from, longest(edge))?;
    if let Some(reason) = about["reason"].as_str() {
        return REASONS
            .iter()
            .find(|r| **r == reason)
            .map(|r| Err(*r))
            .ok_or_else(bad);
    }
    let side = |key: &str| about[key].as_u64().and_then(|n| u32::try_from(n).ok());
    Ok(Ok(Drawn {
        png,
        width: side("width").ok_or_else(bad)?,
        height: side("height").ok_or_else(bad)?,
        gaps: about["gaps"].as_bool().unwrap_or(false),
    }))
}

fn base64(bytes: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let at = |i: usize| u32::from(group.get(i).copied().unwrap_or(0));
        let word = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            if i <= group.len() {
                out.push(char::from(SET[(word >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The `thumbnail` member of an answer.
pub(crate) fn member(picture: &Picture) -> Value {
    match picture {
        Ok(p) => {
            let mut out = json!({
                "type": "image/png",
                "width": p.width,
                "height": p.height,
                "data": base64(&p.png),
            });
            if p.gaps {
                out["gaps"] = json!(true);
            }
            out
        }
        Err(reason) => json!({"reason": reason}),
    }
}

/// `line`, a verdict as one line of JSON, with `picture` in it. With no
/// verdict, the answer of `EXTHUMBNAIL`, which has no `status`.
pub(crate) fn answer(line: Option<&str>, picture: &Picture) -> String {
    let mut reply = line
        .and_then(|l| serde_json::from_str::<Value>(l).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| match line {
            Some(_) => json!({"v": 1, "status": "ERROR", "reason": "unreadable scan answer"}),
            None => json!({"v": 1}),
        });
    reply["thumbnail"] = member(picture);
    super::json_line(&reply)
}

/// `reply` as the log has it: without the bytes of a picture.
pub(crate) fn for_log(reply: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let has_data = reply.windows(8).any(|w| w == b"\"data\":\"");
    let parsed = has_data
        .then(|| serde_json::from_slice::<Value>(reply).ok())
        .flatten();
    let Some(mut value) = parsed else {
        return reply.into();
    };
    if let Some(picture) = value["thumbnail"].as_object_mut() {
        picture.remove("data");
    }
    super::json_line(&value).into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_is_n_or_wxh() {
        let size = |w, h| {
            Some(Size {
                width: w,
                height: h,
            })
        };
        assert_eq!(Size::parse("256"), size(256, 256));
        assert_eq!(Size::parse("320x180"), size(320, 180));
        for bad in [
            "",
            "0",
            "0x5",
            "5x",
            "x5",
            "5X5",
            "+5",
            "5x5x5",
            "a",
            "99999999999",
        ] {
            assert_eq!(Size::parse(bad), None, "{bad:?}");
        }
        assert_eq!(option(b"thumbnail=8x9"), Some(size(8, 9)));
        assert_eq!(option(b"THUMBNAIL=no"), Some(None));
        for other in [&b""[..], b"MULTI", b"THUMBNAIL"] {
            assert_eq!(option(other), None, "{other:?}");
        }
    }

    #[test]
    fn base64_pads_as_rfc_4648_does() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64(plain.as_bytes()), coded);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), "+//+");
    }

    #[test]
    fn a_picture_is_read_as_it_was_sent() {
        let drawn = Ok(Drawn {
            png: vec![1, 2, 3],
            width: 4,
            height: 5,
            gaps: true,
        });
        for picture in [drawn, Err("infected")] {
            let mut wire = Vec::new();
            send(&mut wire, &picture).unwrap();
            let mut from = &wire[..];
            assert_eq!(receive(&mut from, Some(512)).unwrap(), picture);
            assert!(from.is_empty());
            // Cut anywhere, it is an error and not a picture.
            for end in 0..wire.len() {
                assert!(receive(&mut &wire[..end], Some(512)).is_err(), "{end}");
            }
        }
        let mut wire = Vec::new();
        send(&mut wire, &Err("no such reason")).unwrap();
        assert!(receive(&mut &wire[..], None).is_err());
    }

    #[test]
    fn a_part_longer_than_its_edge_allows_is_refused() {
        let mut wire = Vec::new();
        let drawn = Ok(Drawn {
            png: vec![0; 2 << 20],
            width: 1,
            height: 1,
            gaps: false,
        });
        send(&mut wire, &drawn).unwrap();
        assert!(receive(&mut &wire[..], Some(1)).is_err());
        assert!(receive(&mut &wire[..], None).is_ok());
    }

    #[test]
    fn an_answer_has_the_picture_and_the_log_not_its_bytes() {
        let drawn = Ok(Drawn {
            png: b"foo".to_vec(),
            width: 1,
            height: 2,
            gaps: false,
        });
        let line = answer(Some(r#"{"v":1,"status":"OK"}"#), &drawn);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["status"], "OK");
        assert_eq!(value["thumbnail"]["data"], "Zm9v");
        let logged = String::from_utf8(for_log(line.as_bytes()).into_owned()).unwrap();
        assert!(
            !logged.contains("Zm9v") && logged.contains("\"width\":1"),
            "{logged}"
        );
        assert_eq!(for_log(b"stream: OK"), &b"stream: OK"[..]);
        let alone: Value = serde_json::from_str(&answer(None, &Err("disabled"))).unwrap();
        assert!(alone.get("status").is_none(), "{alone}");
        assert_eq!(alone["thumbnail"]["reason"], "disabled");
    }
}
