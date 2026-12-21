//! Material libraries (`.mtl`) of Wavefront OBJ files, as far as a viewer
//! draws them.
//!
//! Read: `newmtl`, `Kd` (one or three numbers), `d` (and `-halo` before its
//! value) and `Tr` (the opacity, and its complement), and `map_Kd` with its
//! options, of which only `-clamp on` is used. A keyword is matched without
//! regard to case. Everything else (`Ka`, `Ks`, `Ns`, `illum`, the other maps,
//! the texture options `-s`, `-o` and `-t`) is ignored.

use super::{Statements, after_keyword, token};
use crate::formats::soup::{number, unit_byte};

/// A material of a library.
#[derive(Debug, Clone)]
pub(super) struct Mtl {
    /// `Kd`, as sRGB bytes.
    pub color: Option<[u8; 3]>,
    /// 0 to 1.
    pub opacity: f32,
    pub map: Option<MapRef>,
}

impl Default for Mtl {
    fn default() -> Self {
        Self {
            color: None,
            opacity: 1.0,
            map: None,
        }
    }
}

/// The image `map_Kd` names.
#[derive(Debug, Clone)]
pub(super) struct MapRef {
    /// As the library writes it.
    pub file: String,
    /// `-clamp on`: the image is not repeated.
    pub clamp: bool,
}

/// The materials of the library `bytes` are, by name, in the order written.
pub(super) fn read(bytes: &[u8]) -> Vec<(String, Mtl)> {
    let mut out: Vec<(String, Mtl)> = Vec::new();
    let mut current: Option<(String, Mtl)> = None;
    let mut statements = Statements::new(bytes);
    while let Some(line) = statements.statement() {
        let (keyword, _) = token(line);
        let rest = after_keyword(line);
        if keyword.eq_ignore_ascii_case(b"newmtl") {
            out.extend(current.take());
            current = Some((String::from_utf8_lossy(rest).into_owned(), Mtl::default()));
            continue;
        }
        let Some((_, m)) = &mut current else {
            continue;
        };
        if keyword.eq_ignore_ascii_case(b"kd") {
            m.color = color(rest);
        } else if keyword.eq_ignore_ascii_case(b"d") {
            // `-halo` says the opacity falls off at the edges: not drawn.
            let (first, after) = token(rest);
            let value = if first.eq_ignore_ascii_case(b"-halo") {
                token(after).0
            } else {
                first
            };
            if let Some(v) = number(value).filter(|v| v.is_finite()) {
                m.opacity = v.clamp(0.0, 1.0) as f32;
            }
        } else if keyword.eq_ignore_ascii_case(b"tr") {
            if let Some(v) = number(token(rest).0).filter(|v| v.is_finite()) {
                m.opacity = (1.0 - v).clamp(0.0, 1.0) as f32;
            }
        } else if keyword.eq_ignore_ascii_case(b"map_kd") {
            m.map = map(rest);
        }
    }
    out.extend(current);
    out
}

/// `Kd`'s value: one number for all three channels, or three.
fn color(rest: &[u8]) -> Option<[u8; 3]> {
    let mut v = Vec::with_capacity(3);
    let mut left = rest;
    while v.len() < 3 {
        let (t, after) = token(left);
        match number(t) {
            Some(n) if n.is_finite() => v.push(unit_byte(n)),
            _ => break,
        }
        left = after;
    }
    match v[..] {
        [r] => Some([r; 3]),
        [r, g, b] => Some([r, g, b]),
        _ => None,
    }
}

/// `map_Kd`'s value: options, each with its arguments, then the file name,
/// which may hold spaces.
fn map(rest: &[u8]) -> Option<MapRef> {
    let mut left = rest.trim_ascii();
    let mut clamp = false;
    loop {
        let (option, after) = token(left);
        if !option.starts_with(b"-") {
            break;
        }
        let option = option.to_ascii_lowercase();
        left = after.trim_ascii_start();
        // Options with a fixed number of arguments, and the three that take
        // one to three numbers.
        let words = match &option[..] {
            b"-blendu" | b"-blendv" | b"-cc" | b"-clamp" | b"-texres" | b"-bm" | b"-imfchan"
            | b"-type" => 1,
            b"-mm" => 2,
            b"-o" | b"-s" | b"-t" => {
                let mut n = 0;
                let mut at = left;
                while n < 3 {
                    let (t, after) = token(at);
                    if number(t).is_none() {
                        break;
                    }
                    n += 1;
                    at = after;
                }
                n
            }
            _ => 0,
        };
        for k in 0..words {
            let (word, after) = token(left);
            if k == 0 && option == b"-clamp" {
                clamp = word.eq_ignore_ascii_case(b"on");
            }
            left = after.trim_ascii_start();
        }
    }
    let file = left.trim_ascii();
    (!file.is_empty()).then(|| MapRef {
        file: String::from_utf8_lossy(file).into_owned(),
        clamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_library_is_read_material_by_material() {
        let m = read(
            b"# lib\nnewmtl red\nKd 1 0 0\nd -halo 0.5\n\nnewmtl Grey Wall\nKD 0.5\nTr 0.25\nmap_Kd -s 2 2 -clamp on my wall.png\n",
        );
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].0, "red");
        assert_eq!(m[0].1.color, Some([255, 0, 0]));
        assert_eq!(m[0].1.opacity, 0.5);
        assert!(m[0].1.map.is_none());
        assert_eq!(m[1].0, "Grey Wall");
        assert_eq!(m[1].1.color, Some([128; 3]));
        assert_eq!(m[1].1.opacity, 0.75);
        let map = m[1].1.map.as_ref().unwrap();
        assert_eq!((map.file.as_str(), map.clamp), ("my wall.png", true));
    }

    #[test]
    fn what_is_not_a_number_or_a_name_is_left_out() {
        let m = read(
            b"Kd 1 0 0\nnewmtl a\nKd spectral file.rfl\nd -halo 2\nmap_Kd -clamp on\nnewmtl b\nKd 0.1 0.2\n",
        );
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].1.color, None);
        assert_eq!(m[0].1.opacity, 1.0);
        assert!(m[0].1.map.is_none());
        assert_eq!(m[1].1.color, None);
    }
}
