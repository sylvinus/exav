//! A JSON pretty printer that works on the tokens and copies each one as it
//! is written: numbers keep their text (2^70 or 1.10 are not rounded by a
//! parse and a print), strings keep their escapes, key order and duplicates
//! stay. Strict: a trailing comma, a comment or a bare word make the text
//! invalid, and `None` is returned.

use super::{Formatted, LineBuilder, class, indent};
use crate::formats::json_lex::{Kind, skip_space, token};

/// Deeper than this is refused: the output indents by two spaces per level.
pub const MAX_DEPTH: usize = 100;

#[derive(Clone, Copy, PartialEq)]
enum State {
    Value,
    Key,
    After,
    End,
}

/// The lines of `text` indented, at most `max_lines` of them, or `None` when
/// it is not valid JSON (or nests deeper than [`MAX_DEPTH`]). The whole text
/// is read either way.
pub fn format_json(text: &str, max_lines: usize) -> Option<Formatted<'_>> {
    let b = text.as_bytes();
    let n = b.len();
    let mut out = LineBuilder::new(max_lines);
    let mut i = 0;
    // true for an object, false for an array.
    let mut stack: Vec<bool> = Vec::new();
    let mut state = State::Value;

    loop {
        i = skip_space(b, i);
        if i >= n {
            break;
        }
        if state == State::End {
            return None;
        }
        let (kind, e) = token(b, i).ok()?;
        match state {
            State::Key => {
                if kind != Kind::Str {
                    return None;
                }
                out.add(&text[i..e], Some(class::KEY));
                i = skip_space(b, e);
                if b.get(i) != Some(&b':') {
                    return None;
                }
                i += 1;
                out.add(": ", None);
                state = State::Value;
            }
            State::After => {
                let object = *stack.last()?;
                let close = if object {
                    Kind::CloseObject
                } else {
                    Kind::CloseArray
                };
                if kind == Kind::Comma {
                    i = e;
                    out.add(",", None);
                    out.end();
                    out.add(indent(stack.len()), None);
                    state = if object { State::Key } else { State::Value };
                } else if kind == close {
                    stack.pop();
                    out.end();
                    out.add(indent(stack.len()), None);
                    out.add(&text[i..e], None);
                    i = e;
                    state = after(&stack);
                } else {
                    return None;
                }
            }
            State::Value => match kind {
                Kind::OpenObject | Kind::OpenArray => {
                    if stack.len() >= MAX_DEPTH {
                        return None;
                    }
                    let object = kind == Kind::OpenObject;
                    i = skip_space(b, e);
                    let (open, close) = if object { ("{", b'}') } else { ("[", b']') };
                    if b.get(i) == Some(&close) {
                        i += 1;
                        out.add(if object { "{}" } else { "[]" }, None);
                        state = after(&stack);
                    } else {
                        stack.push(object);
                        out.add(open, None);
                        out.end();
                        out.add(indent(stack.len()), None);
                        state = if object { State::Key } else { State::Value };
                    }
                }
                Kind::Str | Kind::Num | Kind::Literal => {
                    let cls = match kind {
                        Kind::Str => class::STR,
                        Kind::Num => class::NUM,
                        _ => class::LIT,
                    };
                    out.add(&text[i..e], Some(cls));
                    i = e;
                    state = after(&stack);
                }
                _ => return None,
            },
            State::End => return None,
        }
    }
    if state != State::End {
        return None;
    }
    out.finish();
    Some(Formatted {
        lines: out.lines,
        more: out.full,
        well_formed: true,
    })
}

fn after(stack: &[bool]) -> State {
    if stack.is_empty() {
        State::End
    } else {
        State::After
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn show(text: &str, max: usize) -> Option<String> {
        format_json(text, max).map(|f| {
            f.lines
                .iter()
                .map(|l| l.text())
                .collect::<Vec<_>>()
                .join("\n")
        })
    }

    fn show_all(text: &str) -> Option<String> {
        show(text, 50_000)
    }

    #[test]
    fn indents_by_two_spaces_one_value_per_line() {
        assert_eq!(
            show_all(r#"{"a":[1,2,{"b":null}],"c":"x","d":true}"#).unwrap(),
            [
                "{",
                r#"  "a": ["#,
                "    1,",
                "    2,",
                "    {",
                r#"      "b": null"#,
                "    }",
                "  ],",
                r#"  "c": "x","#,
                r#"  "d": true"#,
                "}",
            ]
            .join("\n")
        );
    }

    #[test]
    fn keeps_empty_containers_on_one_line() {
        assert_eq!(
            show_all(r#"{"a":{},"b":[ ],"c":[[]]}"#).unwrap(),
            [
                "{",
                r#"  "a": {},"#,
                r#"  "b": [],"#,
                r#"  "c": ["#,
                "    []",
                "  ]",
                "}"
            ]
            .join("\n")
        );
    }

    #[test]
    fn keeps_the_text_of_numbers_and_strings_exactly() {
        let src = r#"[12345678901234567890123,1.10,-0,1E+2,0.1e-7,"é\n\/","é"]"#;
        let out = show_all(src).unwrap();
        for token in [
            "12345678901234567890123",
            "1.10",
            "-0",
            "1E+2",
            "0.1e-7",
            r#""é\n\/""#,
            r#""é""#,
        ] {
            assert!(out.contains(token), "{token}");
        }
    }

    #[test]
    fn keeps_key_order_and_duplicate_keys() {
        assert_eq!(
            show_all(r#"{"b":1,"a":2,"b":3}"#).unwrap(),
            "{\n  \"b\": 1,\n  \"a\": 2,\n  \"b\": 3\n}"
        );
    }

    /// `s` without the whitespace outside its strings.
    fn compact(s: &str) -> String {
        let (mut out, mut inside, mut escaped) = (String::new(), false, false);
        for c in s.chars() {
            if inside {
                out.push(c);
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => inside = false,
                    _ => {}
                }
            } else if !c.is_whitespace() {
                inside = c == '"';
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn says_the_same_thing_as_the_input() {
        for s in [
            r#"{"menu":{"id":"file","items":[{"label":"New","shortcut":null},{"label":"Open","n":[1,2.5,-3e2]}],"on":false}}"#,
            r#"[[],{},[[[]]],"a\"b"]"#,
            r#""just a string""#,
            "  42  ",
            "{ \"a\" : 1 ,\n\t\"b\" : [ 1 , 2 ] }",
        ] {
            assert_eq!(compact(&show_all(s).unwrap()), compact(s), "{s}");
        }
    }

    #[test]
    fn marks_the_parts_so_that_they_can_be_coloured_without_changing_the_text() {
        let f = format_json(r#"{"k":"v","n":1,"t":null}"#, 100).unwrap();
        let of = |cls: &str| -> Vec<&str> {
            f.lines
                .iter()
                .flat_map(|l| match l {
                    super::super::Line::Segs(s) => s.clone(),
                    _ => vec![],
                })
                .filter(|s| s.class == Some(cls))
                .map(|s| s.text)
                .collect()
        };
        assert_eq!(of(class::KEY), [r#""k""#, r#""n""#, r#""t""#]);
        assert_eq!(of(class::STR), [r#""v""#]);
        assert_eq!(of(class::NUM), ["1"]);
        assert_eq!(of(class::LIT), ["null"]);
    }

    #[test]
    fn refuses_what_is_not_strict_json() {
        for bad in [
            "",
            "   ",
            "{",
            "}",
            "[1,]",
            "[,1]",
            r#"{"a":1,}"#,
            "{'a':1}",
            "{a:1}",
            "[1 2]",
            r#"{"a" 1}"#,
            r#"{"a":}"#,
            "[1]x",
            "[1][2]",
            "// c\n[1]",
            "[1 /* c */]",
            "NaN",
            "[Infinity]",
            "[01]",
            "[1.]",
            "[.5]",
            "[+1]",
            "[1e]",
            "[-]",
            "[tru]",
            "[nulll]",
            "[True]",
            "\"unterminated",
            r#""bad \x escape""#,
            r#""\u12G4""#,
            "\"raw\nnewline\"",
            "\"raw\ttab\"",
            r#"{"a":1 "b":2}"#,
            r#"{"a":1:2}"#,
            "{1:2}",
            "[{]}",
        ] {
            assert!(format_json(bad, 50_000).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn refuses_nesting_deeper_than_the_limit_and_accepts_it_at_the_limit() {
        let deep = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(format_json(&deep(MAX_DEPTH), 50_000).is_some());
        assert!(format_json(&deep(MAX_DEPTH + 1), 50_000).is_none());
        let objects = |n: usize| r#"{"a":"#.repeat(n) + "1" + &"}".repeat(n);
        assert!(format_json(&objects(MAX_DEPTH), 50_000).is_some());
        assert!(format_json(&objects(MAX_DEPTH + 1), 50_000).is_none());
    }

    #[test]
    fn stops_keeping_lines_at_the_cap_and_says_so() {
        let items: Vec<String> = (0..1000).map(|i| i.to_string()).collect();
        let text = format!("[{}]", items.join(","));
        let f = format_json(&text, 100).unwrap();
        assert_eq!(f.lines.len(), 100);
        assert!(f.more);
        let first: Vec<String> = f.lines.iter().take(3).map(|l| l.text()).collect();
        assert_eq!(first, ["[", "  0,", "  1,"]);
        assert!(!format_json(&text, 5000).unwrap().more);
    }

    #[test]
    fn is_quick_on_hostile_input() {
        let t = Instant::now();
        for s in [
            "[".repeat(2_000_000),
            r#"{"a":"#.repeat(400_000),
            format!("[\"{}", "\\".repeat(1_000_001)),
            format!("[{}1]", "1,".repeat(1_000_000)),
            format!("[{}\"x\"", "\"x\",".repeat(500_000)),
            format!("\"{}\"", "a".repeat(2_000_000)),
            format!("[{}{{}}]", "{\"a\":[]},".repeat(200_000)),
        ] {
            format_json(&s, 50_000);
        }
        // The page's test allowed 5 s in a JavaScript engine; this one runs unoptimised.
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }
}
