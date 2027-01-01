//! Where a rule file that does not parse can be cut into rules, so that the
//! ones without an error are still loaded.

use std::collections::HashSet;

use crate::yara::parser::Parser;
use crate::yara::parser::ast::Error as AstError;
use crate::yara::parser::cst::{Event, SyntaxKind};

/// A rule that is left out because it does not parse.
pub(super) struct BadRule<'s> {
    pub name: &'s str,
    /// Where its first token starts.
    pub start: usize,
    /// Where the next top-level item starts.
    pub end: usize,
    /// The first error found in it, and where.
    pub error: (usize, String),
}

/// A top-level node of the parser's events.
struct Node {
    kind: SyntaxKind,
    start: usize,
    /// Its tokens, comments and white space left out.
    tokens: Vec<(SyntaxKind, usize, usize)>,
    errors: Vec<(usize, String)>,
}

impl Node {
    /// The name of the rule the node is the declaration of, and whether the
    /// rule is `global`. A rule that did not parse is a node of kind `ERROR`
    /// that starts as a declaration does.
    fn rule<'s>(&self, src: &'s str) -> Option<(&'s str, bool)> {
        let mut tokens = self.tokens.iter();
        let mut global = false;
        loop {
            match tokens.next()?.0 {
                SyntaxKind::GLOBAL_KW => global = true,
                SyntaxKind::PRIVATE_KW => {}
                SyntaxKind::RULE_KW => break,
                _ => return None,
            }
        }
        let &(kind, start, end) = tokens.next()?;
        (kind == SyntaxKind::IDENT).then(|| (&src[start..end], global))
    }
}

/// The rules of `src` to leave out for `errors`, in the order of the file.
/// `Err` when the file cannot be cut around an error, or a `global` rule has
/// one: the offset and the reason.
pub(super) fn bad_rules<'s>(
    src: &'s str,
    errors: &[AstError],
) -> Result<Vec<BadRule<'s>>, (usize, String)> {
    let nodes = nodes(src)?;

    // The errors of the parser, and those found while building the AST, which
    // are inside the rule they are about.
    let mut found: Vec<Vec<(usize, String)>> = nodes.iter().map(|n| n.errors.clone()).collect();
    let parser_errors: HashSet<(usize, &str)> = nodes
        .iter()
        .flat_map(|n| n.errors.iter().map(|(at, m)| (*at, m.as_str())))
        .collect();
    for error in errors {
        let (at, message) = super::compiler::error_text(error);
        if parser_errors.contains(&(at, message.as_str())) {
            continue;
        }
        let i = nodes.partition_point(|n| n.start <= at);
        if i == 0 || nodes[i - 1].kind != SyntaxKind::RULE_DECL {
            return Err((at, message));
        }
        found[i - 1].push((at, message));
    }

    let mut bad = Vec::new();
    let mut i = 0;
    while i < nodes.len() {
        let node = &nodes[i];
        let rule = node.rule(src);
        let is_rule =
            rule.is_some() && matches!(node.kind, SyntaxKind::RULE_DECL | SyntaxKind::ERROR);
        let good = found[i].is_empty()
            && (node.kind != SyntaxKind::ERROR)
            && (is_rule
                || matches!(
                    node.kind,
                    SyntaxKind::IMPORT_STMT | SyntaxKind::INCLUDE_STMT
                ));
        if good {
            i += 1;
            continue;
        }
        let first_error = found[i].first().cloned();
        let (Some((name, global)), true) = (rule, is_rule) else {
            let (at, why) = first_error.unwrap_or((node.start, "text outside any rule".into()));
            return Err((at, why));
        };
        let error = first_error.unwrap_or((node.start, "syntax error".into()));
        // What the parser passed over to reach the next item is the rest of a
        // rule that did not parse. After one that did, it cannot be placed.
        let mut next = i + 1;
        while next < nodes.len()
            && nodes[next].kind == SyntaxKind::ERROR
            && nodes[next].rule(src).is_none()
        {
            if node.kind != SyntaxKind::ERROR {
                return Err(error);
            }
            next += 1;
        }
        let end = nodes.get(next).map_or(src.len(), |n| n.start);
        if global {
            return Err((error.0, format!("in global rule {name}: {}", error.1)));
        }
        // A word before the next item may be a modifier of it, misspelt.
        let last = nodes[i..next].iter().rev().find_map(|n| n.tokens.last());
        if next < nodes.len() && last.is_some_and(|t| t.0 == SyntaxKind::IDENT) {
            return Err(error);
        }
        if has_rule_header(&src[node.start..end]) {
            return Err(error);
        }
        bad.push(BadRule {
            name,
            start: node.start,
            end,
            error,
        });
        i = next;
    }
    Ok(bad)
}

/// The top-level nodes of `src`, each with the errors told after it.
fn nodes(src: &str) -> Result<Vec<Node>, (usize, String)> {
    let mut nodes: Vec<Node> = Vec::new();
    // 0 outside `SOURCE_FILE`, 1 between its items.
    let mut depth = 0usize;
    let mut reached = 0;
    for event in Parser::new(src.as_bytes()) {
        match event {
            Event::Begin { kind, span } => {
                if depth == 1 {
                    nodes.push(Node {
                        kind,
                        start: span.start(),
                        tokens: Vec::new(),
                        errors: Vec::new(),
                    });
                }
                depth += 1;
            }
            Event::End { .. } => depth = depth.saturating_sub(1),
            Event::Token { kind, span } => {
                reached = reached.max(span.end());
                if matches!(
                    kind,
                    SyntaxKind::WHITESPACE | SyntaxKind::NEWLINE | SyntaxKind::COMMENT
                ) {
                    continue;
                }
                // Read as code, what follows would bring back to life the
                // rules that were meant to be commented out.
                if src[span.start()..].starts_with("/*") {
                    return Err((span.start(), "unclosed comment".into()));
                }
                match nodes.last_mut() {
                    Some(node) if depth > 1 => {
                        // The node starts where the token before it ends.
                        if node.tokens.is_empty() {
                            node.start = span.start();
                        }
                        node.tokens.push((kind, span.start(), span.end()));
                    }
                    _ => return Err((span.start(), "text outside any rule".into())),
                }
            }
            Event::Error { message, span } => {
                if message == "unclosed comment" {
                    return Err((span.start(), message));
                }
                match nodes.last_mut() {
                    Some(node) => node.errors.push((span.start(), message)),
                    None => return Err((span.start(), message)),
                }
            }
        }
    }
    // The parser gives up on a source that costs it too much.
    if !src.as_bytes()[reached.min(src.len())..]
        .iter()
        .all(u8::is_ascii_whitespace)
    {
        return Err((reached, "the parser stopped here".into()));
    }
    Ok(nodes)
}

/// Whether a line of `text` after its first starts as a rule does: the parser
/// read past a rule without seeing it.
fn has_rule_header(text: &str) -> bool {
    text.lines().skip(1).any(|line| {
        let mut words = line.split_whitespace();
        let mut word = words.next();
        while matches!(word, Some("private" | "global")) {
            word = words.next();
        }
        word == Some("rule") && words.next().is_some()
    })
}
