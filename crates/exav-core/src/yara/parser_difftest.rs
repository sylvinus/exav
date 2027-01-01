//! The vendored parser (`super::parser`) against yara-x-parser, which it comes
//! from: the same AST and the same errors, over the rules found in this crate
//! and seeded mutants of them.
//!
//! `EXAV_DEBUG_YARA_PARSER_CORPUS` names a directory of more rule files to run.
//!
//! The one difference in form: a literal's bytes are a `Vec<u8>` here and a
//! `BString` upstream, so their `Debug` text is rewritten before comparing.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use crate::yara::parser::ast;

const MUTANTS: usize = 6000;

fn ours(src: &[u8]) -> String {
    let ast = ast::AST::from(src);
    let mut out = String::new();
    for item in ast.items() {
        out += &match item {
            ast::Item::Import(i) => format!("{i:?}\n"),
            ast::Item::Include(i) => format!("{i:?}\n"),
            ast::Item::Rule(r) => format!("{r:?}\n"),
        };
    }
    bytes_as_bstr(&format!("{out}{:?}", ast.errors()))
}

fn theirs(src: &[u8]) -> String {
    use yara_x_parser::ast::{AST, Item};

    let ast = AST::from(src);
    let mut out = String::new();
    for item in ast.items() {
        out += &match item {
            Item::Import(i) => format!("{i:?}\n"),
            Item::Include(i) => format!("{i:?}\n"),
            Item::Rule(r) => format!("{r:?}\n"),
        };
    }
    format!("{out}{:?}", ast.errors())
}

/// `value: [97, 98]` and `Bytes(([97, 98]` as a `BString` prints them.
fn bytes_as_bstr(text: &str) -> String {
    let mut text = text.to_string();
    for marker in ["value: [", "Bytes((["] {
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(marker) {
            let open = at + marker.len() - 1;
            let close = open + rest[open..].find(']').expect("a list closes");
            let list = &rest[open + 1..close];
            let bytes: Result<Vec<u8>, _> = list
                .split(", ")
                .filter(|n| !n.is_empty())
                .map(str::parse)
                .collect();
            out += &rest[..open];
            match bytes {
                Ok(bytes) => out += &format!("{:?}", bstr::BStr::new(&bytes)),
                Err(_) => out += &rest[open..=close],
            }
            rest = &rest[close + 1..];
        }
        out += rest;
        text = out;
    }
    text
}

/// Every file under `dir` whose extension is one of `extensions`.
fn files(dir: &Path, extensions: &[&str], found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, extensions, found);
        } else if path
            .extension()
            .is_some_and(|e| extensions.iter().any(|x| e == *x))
        {
            found.push(path);
        }
    }
}

/// The rules written in Rust string literals, with the common escapes undone.
/// Where one ends is a guess: at the first `}` of its condition (a raw string),
/// and at the first bare quote (a plain one). A wrong guess is one more input
/// with errors.
fn embedded(source: &str, seeds: &mut Vec<Vec<u8>>) {
    for chunk in source.split("rule ").skip(1) {
        let Some(condition) = chunk.find("condition:") else {
            continue;
        };
        let tail = &chunk[condition..];
        let brace = tail.find('}');
        let quote = tail
            .match_indices('"')
            .map(|(at, _)| at)
            .find(|&at| !tail[..at].ends_with('\\'));
        for end in [brace.map(|b| b + 1), quote].into_iter().flatten() {
            let text = format!("rule {}", &chunk[..condition + end])
                .replace("\\\n", "\n")
                .replace("\\n", "\n")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .replace("{{", "{")
                .replace("}}", "}");
            seeds.push(text.into_bytes());
        }
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let core = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo = core.join("../..");
    let mut seeds = Vec::new();

    let mut rules = Vec::new();
    for dir in [
        "crates/exav-core/tests",
        "fuzz/db",
        "fuzz/seeds/yara",
        "scripts",
    ] {
        files(&repo.join(dir), &["yar", "yara"], &mut rules);
    }
    if let Some(dir) = std::env::var_os("EXAV_DEBUG_YARA_PARSER_CORPUS") {
        files(Path::new(&dir), &["yar", "yara", "in"], &mut rules);
    }
    let mut sources = Vec::new();
    files(&core.join("src/yara"), &["rs"], &mut sources);
    files(&core.join("tests"), &["rs"], &mut sources);
    rules.sort();
    sources.sort();

    for path in rules {
        seeds.push(std::fs::read(path).expect("a rule file"));
    }
    for path in sources {
        embedded(
            &std::fs::read_to_string(path).expect("a source file"),
            &mut seeds,
        );
    }
    seeds.push(EVERY_FORM.as_bytes().to_vec());
    seeds
}

/// What the rules found may not hold: each escape, modifier and expression.
const EVERY_FORM: &str = r##"
import "pe"
include "other.yar"
global private rule every : one two {
  meta: s = "a\t\n\r\0\\\"\x41é" u = "plain" m = """long
  and \t""" i = -7 f = -1.5 b = true
  strings:
    $a = "\t\x00\xff\"" nocase wide ascii fullword private
    $b = "x" xor(1-9)  $c = "y" base64("!@#$%^&*(){}[].,|ABCDEFGHIJ0123456789abcdefghijklmnopqrstuvwxyzKL") base64wide
    $d = /a[0-9]+\/b/is wide  $e = { 01 ?2 3? ~44 ~?5 [1-3] (AA | BB ?? [-] CC) [2-] [4] DD }
    $ = "anonymous" xor
  condition:
    (#a in (0..filesize) > 1 or @a[1] < !a[2] * 3 \ 4 % 5 + 6 - 7 and not defined entrypoint)
    and $a at 0x10 and $b in (1KB..2MB) and -1.5 != ~2 and 1 << 2 >> 3 & 4 | 5 ^ 6 >= 0o17
    and for any i in (1, 2, 3) : (i <= pe.sections[i].raw_data_offset)
    and for all k, v in pe.version_info : (k iequals "a\tb" or v contains "c")
    and for 2 of ($a, $b*) : ($) and any of them in (0..9) and 50% of ($a*) at 0
    and none of (true, false) and with x = 1, y = x + 1 : ( y == 2 )
    and "a" startswith "b" and "a" icontains "b" and "a" endswith "b" and "a" istartswith "b"
    and "a" iendswith "b" and "abc" matches /b+/s and pe.imphash(1, "z") == "\x7a"
}
"##;

/// xorshift64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }
}

#[rustfmt::skip]
const PIECES: &[&str] = &[
    "rule", "private", "global", "import", "include", "meta", "strings", "condition", "and", "or",
    "not", "defined", "of", "them", "for", "all", "any", "none", "with", "in", "at", "filesize",
    "entrypoint", "true", "false", "ascii", "wide", "nocase", "fullword", "xor", "base64",
    "base64wide", "contains", "icontains", "matches", "iequals", "$a", "$*", "#a", "@a", "!a",
    "a", "(", ")", "{", "}", "[", "]", ":", ",", ".", "..", "=", "==", "!=", "<", "<=", ">>",
    "<<", "+", "-", "*", "\\", "%", "|", "&", "^", "~", "?", "??", "A?", "~FF", "\"", "\"a\"",
    "\"\\x41\\n\"", "\"\\q\"", "\"\"\"", "/a+/", "/x/is", "/x/q", "0", "1", "0x", "0o7", "10KB",
    "2MB", "99999999999999999999", "1.5", "_", "/*", "*/", "//", "\n", " ", "é", "\u{a0}",
    "\0", "\r\n",
];

fn mutant(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut data = seeds[rng.below(seeds.len())].clone();
    for _ in 0..=rng.below(4) {
        let at = rng.below(data.len() + 1);
        let len = rng.below(24).min(data.len() - at);
        match rng.below(7) {
            0 => drop(data.drain(at..at + len)),
            1 => {
                let copy = data[at..at + len].to_vec();
                data.splice(at..at, copy);
            }
            2 | 3 => {
                let piece = PIECES[rng.below(PIECES.len())].as_bytes();
                let cut = if rng.below(2) == 0 { len.min(4) } else { 0 };
                data.splice(at..at + cut, piece.iter().copied());
            }
            4 => {
                if at < data.len() {
                    data[at] = rng.below(256) as u8;
                }
            }
            5 => data.truncate(at),
            _ => {
                let other = &seeds[rng.below(seeds.len())];
                let from = rng.below(other.len() + 1);
                data.splice(at.., other[from..].iter().copied());
            }
        }
    }
    data.truncate(16 * 1024);
    data
}

/// `None` when the parser panicked.
fn parsed(parser: fn(&[u8]) -> String, src: &[u8]) -> Option<String> {
    catch_unwind(AssertUnwindSafe(|| parser(src))).ok()
}

#[test]
fn the_vendored_parser_answers_as_yara_x_parser() {
    let every = ours(EVERY_FORM.as_bytes());
    assert!(every.ends_with("[]"), "EVERY_FORM has errors: {every}");
    let seeds = seeds();
    let whole = seeds.iter().filter(|s| ours(s).ends_with("[]")).count();
    assert!(whole > 300, "{whole} of {} rules parse", seeds.len());

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let inputs = seeds
        .iter()
        .cloned()
        .chain((0..MUTANTS).map(|_| mutant(&mut rng, &seeds)));
    let (mut clean, mut failed) = (0, 0);
    for src in inputs {
        let (new, old) = (parsed(ours, &src), parsed(theirs, &src));
        assert_eq!(new, old, "on {:?}", String::from_utf8_lossy(&src));
        match new {
            Some(dump) if dump.ends_with("[]") => clean += 1,
            _ => failed += 1,
        }
        // `meta_to_string` shows a literal's bytes as `BString` did.
        assert_eq!(
            String::from_utf8_lossy(&src),
            bstr::BStr::new(&src).to_string()
        );
    }
    println!(
        "{} seeds ({whole} without errors): {clean} inputs parsed, {failed} with errors",
        seeds.len()
    );
    assert!(clean > 500 && failed > 1000, "{clean} clean, {failed} not");
}
