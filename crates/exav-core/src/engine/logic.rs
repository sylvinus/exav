//! `.ldb` logical-signature boolean-expression parser and evaluator. Split out
//! of `mod.rs`; every item is `pub(super)` (internal to the `engine` module).

use super::*;

/// A parsed logical expression.
#[derive(Serialize, Deserialize)]
pub(super) enum Node {
    /// Bare subsig: matched at least once.
    Sub(usize),
    /// Subsig match-count compared to x.
    SubCmp(usize, Cmp, u32),
    /// Group: total matches across `ids` compared to x, and (if Some) at least
    /// y *distinct* subsigs in the group matched.
    GroupCmp(Vec<usize>, Cmp, u32, Option<u32>),
    And(Vec<Node>),
    Or(Vec<Node>),
    /// A count on a group that is not a plain list of alternatives: see
    /// [`Node::tally`].
    Count(Box<Node>, Cmp, u32, Option<u32>),
}

/// What a counted group sees of an expression inside it.
#[derive(Default)]
struct Tally {
    holds: bool,
    total: u32,
    /// The subsignatures whose condition holds, each once.
    ids: Vec<usize>,
}

pub(super) fn cmp_ok(c: Cmp, v: u32, x: u32) -> bool {
    match c {
        Cmp::Eq => v == x,
        Cmp::Gt => v > x,
        Cmp::Lt => v < x,
    }
}

impl Node {
    pub(super) fn eval(&self, count: &dyn Fn(usize) -> u32) -> bool {
        match self {
            Node::Sub(i) => count(*i) > 0,
            Node::SubCmp(i, c, x) => cmp_ok(*c, count(*i), *x),
            Node::GroupCmp(ids, c, x, y) => {
                let total = ids.iter().fold(0u32, |a, &i| a.saturating_add(count(i)));
                if !cmp_ok(*c, total, *x) {
                    return false;
                }
                match y {
                    Some(y) => ids.iter().filter(|&&i| count(i) > 0).count() as u32 >= *y,
                    None => true,
                }
            }
            Node::And(v) => v.iter().all(|n| n.eval(count)),
            Node::Or(v) => v.iter().any(|n| n.eval(count)),
            Node::Count(..) => self.tally(count).holds,
        }
    }

    /// The matches a counted group takes from this expression, as clamscan
    /// counts them: none from a subsignature or group whose own comparison
    /// fails, none from an `&` with a side that fails, the sum of both sides
    /// otherwise.
    fn tally(&self, count: &dyn Fn(usize) -> u32) -> Tally {
        match self {
            Node::Sub(i) | Node::SubCmp(i, ..) => {
                if !self.eval(count) {
                    return Tally::default();
                }
                Tally {
                    holds: true,
                    total: count(*i),
                    ids: vec![*i],
                }
            }
            Node::GroupCmp(ids, ..) => {
                if !self.eval(count) {
                    return Tally::default();
                }
                let matched = |i: &usize| count(*i) > 0;
                Tally {
                    holds: true,
                    total: ids.iter().fold(0, |a, &i| a.saturating_add(count(i))),
                    ids: ids.iter().copied().filter(matched).collect(),
                }
            }
            Node::Count(inner, c, x, y) => {
                let t = inner.tally(count);
                if cmp_ok(*c, t.total, *x) && y.is_none_or(|y| t.ids.len() as u64 >= u64::from(y)) {
                    Tally { holds: true, ..t }
                } else {
                    Tally::default()
                }
            }
            Node::And(v) | Node::Or(v) => {
                let all = matches!(self, Node::And(_));
                let mut sum = Tally {
                    holds: all,
                    ..Tally::default()
                };
                for n in v {
                    let t = n.tally(count);
                    if all && !t.holds {
                        return Tally::default();
                    }
                    sum.holds |= t.holds;
                    sum.total = sum.total.saturating_add(t.total);
                    sum.ids.extend(t.ids);
                }
                sum.ids.sort_unstable();
                sum.ids.dedup();
                sum
            }
        }
    }

    /// Whether `pred` is true of a subsignature this expression names.
    fn any_id(&self, pred: &dyn Fn(usize) -> bool) -> bool {
        match self {
            Node::Sub(i) | Node::SubCmp(i, ..) => pred(*i),
            Node::GroupCmp(ids, ..) => ids.iter().any(|&i| pred(i)),
            Node::And(v) | Node::Or(v) => v.iter().any(|n| n.any_id(pred)),
            Node::Count(inner, ..) => inner.any_id(pred),
        }
    }

    /// Sound satisfiability over-approximation: can this expression *possibly*
    /// evaluate true, given that subsigs for which `unknown(i)` is `Some(max)`
    /// have a not-yet-computed count anywhere in `0..=max` (PCRE/bcomp/fuzzy
    /// subsigs: 1, or unbounded for a PCRE counting every match), while the
    /// rest have the fixed count `count(i)`? Returns false only when NO
    /// assignment of the unknowns can satisfy the expression, so a caller may
    /// safely skip evaluating those (expensive) subsigs. Unknowns appearing in
    /// multiple leaves are treated independently (an over-approximation), so the
    /// result can be a false "possible" but never a false "impossible": pruning
    /// stays FN-safe.
    pub(super) fn can_be_true(
        &self,
        count: &dyn Fn(usize) -> u32,
        unknown: &dyn Fn(usize) -> Option<u32>,
    ) -> bool {
        match self {
            Node::Sub(i) => unknown(*i).is_some() || count(*i) > 0,
            Node::SubCmp(i, c, x) => match unknown(*i) {
                // Some value in 0..=max satisfies the comparison.
                Some(max) => match c {
                    Cmp::Gt => max > *x,
                    Cmp::Lt => *x > 0,
                    Cmp::Eq => *x <= max,
                },
                None => cmp_ok(*c, count(*i), *x),
            },
            Node::GroupCmp(ids, c, x, y) => {
                let known_sum: u64 = ids
                    .iter()
                    .filter(|&&i| unknown(i).is_none())
                    .map(|&i| u64::from(count(i)))
                    .sum();
                let unknown_max: u64 = ids.iter().filter_map(|&i| unknown(i)).map(u64::from).sum();
                let nunk = ids.iter().filter(|&&i| unknown(i).is_some()).count() as u32;
                // The group total is achievable anywhere in
                // [known_sum, known_sum + unknown_max].
                let x64 = u64::from(*x);
                let total_ok = match c {
                    Cmp::Gt => known_sum + unknown_max > x64,
                    Cmp::Lt => known_sum < x64,
                    Cmp::Eq => x64 >= known_sum && x64 <= known_sum + unknown_max,
                };
                if !total_ok {
                    return false;
                }
                match y {
                    Some(y) => {
                        let known_distinct = ids
                            .iter()
                            .filter(|&&i| unknown(i).is_none() && count(i) > 0)
                            .count() as u32;
                        known_distinct + nunk >= *y
                    }
                    None => true,
                }
            }
            Node::And(v) => v.iter().all(|n| n.can_be_true(count, unknown)),
            Node::Or(v) => v.iter().any(|n| n.can_be_true(count, unknown)),
            Node::Count(..) => self.any_id(&|i| unknown(i).is_some()) || self.eval(count),
        }
    }

    /// Sound satisfiability over-approximation for pruning *before* any body
    /// subsignature is verified. `absent(i)` marks a subsig whose count is
    /// certainly 0 because no body of it has an anchor hit anywhere in the
    /// buffer; every other subsig is free to take any count.
    ///
    /// Distinct from [`Self::can_be_true`], whose unknowns are binary: a body
    /// subsig can match many times, so a 0-or-1 unknown would wrongly prune
    /// `SubCmp(i, Gt, 5)` and lose the signature. Returns false only when no
    /// assignment of the free subsigs can satisfy the expression, so pruning
    /// stays FN-safe; `total` and `distinct` in a group are over-approximated
    /// independently, which can only yield a false "possible".
    pub(super) fn can_be_true_absent(&self, absent: &dyn Fn(usize) -> bool) -> bool {
        // A free count ranges over all of `u32`, so a comparison is satisfiable
        // unless the bound itself rules every value out.
        let free_cmp_ok = |c: Cmp, x: u32| match c {
            Cmp::Eq => true,
            Cmp::Gt => x < u32::MAX,
            Cmp::Lt => x > 0,
        };
        match self {
            Node::Sub(i) => !absent(*i),
            Node::SubCmp(i, c, x) => {
                if absent(*i) {
                    cmp_ok(*c, 0, *x)
                } else {
                    free_cmp_ok(*c, *x)
                }
            }
            Node::GroupCmp(ids, c, x, y) => {
                let nfree = ids.iter().filter(|&&i| !absent(i)).count() as u32;
                if nfree == 0 {
                    return cmp_ok(*c, 0, *x) && y.is_none_or(|y| y == 0);
                }
                free_cmp_ok(*c, *x) && y.is_none_or(|y| nfree >= y)
            }
            Node::And(v) => v.iter().all(|n| n.can_be_true_absent(absent)),
            Node::Or(v) => v.iter().any(|n| n.can_be_true_absent(absent)),
            Node::Count(..) => self.any_id(&|i| !absent(i)) || self.eval(&|_| 0),
        }
    }

    /// True if every subsig id referenced is `< nsubs`.
    pub(super) fn ids_within(&self, nsubs: usize) -> bool {
        !self.any_id(&|i| i >= nsubs)
    }

    /// The subsignatures of a group that is one of them or a list of different
    /// ones joined by `|`: its count is the sum of theirs.
    fn alternatives(&self) -> Option<Vec<usize>> {
        let sub = |n: &Node| match n {
            Node::Sub(i) => Some(*i),
            _ => None,
        };
        let ids: Vec<usize> = match self {
            Node::Or(v) => v.iter().map(sub).collect::<Option<_>>()?,
            n => vec![sub(n)?],
        };
        let mut distinct = ids.clone();
        distinct.sort_unstable();
        distinct.dedup();
        (distinct.len() == ids.len()).then_some(ids)
    }
}

pub(super) fn parse_expr(expr: &str) -> Option<Node> {
    let tokens: Vec<u8> = expr.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut p = Parser {
        s: &tokens,
        i: 0,
        depth: 0,
        switches: 0,
    };
    let node = p.expr()?;
    if p.i == p.s.len() {
        Some(node)
    } else {
        None
    }
}

/// Parentheses a logical expression may nest. Each is a level of recursion in
/// the parser and in everything that walks the tree after it; real signatures
/// nest a handful.
const MAX_NESTING: u32 = 64;

pub(super) struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: u32,
    /// Changes between `&` and `|` within a level, in all: each adds a level to
    /// the tree, as a parenthesis does.
    switches: u32,
}

impl Parser<'_> {
    /// Operands joined by `&` and `|`, which clamscan gives no precedence:
    /// outside parentheses it groups from the right (`0&1|2` is `0&(1|2)`),
    /// inside them from the left (`(0|1&2)` is `(0|1)&2`).
    fn expr(&mut self) -> Option<Node> {
        let mut operands = vec![self.atom()?];
        let mut ops = Vec::new();
        while let Some(op @ (b'&' | b'|')) = self.peek() {
            self.i += 1;
            if ops.last().is_some_and(|&last| last != op) {
                self.switches += 1;
                if self.switches > MAX_NESTING {
                    return None;
                }
            }
            ops.push(op);
            operands.push(self.atom()?);
        }
        let from_right = self.depth == 0;
        if from_right {
            operands.reverse();
            ops.reverse();
        }
        let mut operands = operands.into_iter();
        let mut node = operands.next()?;
        // One node for each run of the same operator.
        for run in ops.chunk_by(|a, b| a == b) {
            let mut v = vec![node];
            v.extend(operands.by_ref().take(run.len()));
            if from_right {
                v.reverse();
            }
            node = if run[0] == b'&' { Node::And(v) } else { Node::Or(v) };
        }
        Some(node)
    }

    fn atom(&mut self) -> Option<Node> {
        match self.peek()? {
            b'(' => {
                if self.depth >= MAX_NESTING {
                    return None;
                }
                self.i += 1;
                self.depth += 1;
                let inner = self.expr();
                self.depth -= 1;
                let inner = inner?;
                if self.peek() != Some(b')') {
                    return None;
                }
                self.i += 1;
                // A count modifier on a group counts total matches across the
                // group's subsigs (and, with `,y`, distinct subsigs matched).
                if let Some(cmp) = self.cmp() {
                    let (x, y) = self.count_args()?;
                    Some(match inner.alternatives() {
                        Some(ids) => Node::GroupCmp(ids, cmp, x, y),
                        None => Node::Count(Box::new(inner), cmp, x, y),
                    })
                } else {
                    Some(inner)
                }
            }
            b'0'..=b'9' => {
                // A subsignature past `usize` is none that exists.
                let sub = usize::try_from(self.number()?).unwrap_or(usize::MAX);
                if let Some(cmp) = self.cmp() {
                    let (x, _y) = self.count_args()?; // single subsig: y is ignored
                    Some(Node::SubCmp(sub, cmp, x))
                } else {
                    self.skip_colon_suffix();
                    Some(Node::Sub(sub))
                }
            }
            _ => None,
        }
    }

    /// Discard a `:`-suffix on a subsignature reference.
    ///
    /// `0:0` means `0`. This is not in any grammar and looks like a typo, but a
    /// live `daily` signature (`Win.Trojan.Agent-6825810-0-6852456-0`) carries
    /// `0:0&((1>20&2>10&3)|(4))` and clamscan loads and fires it, so refusing
    /// the line cost a real detection. Three probes pinned the behaviour down:
    /// `0:1&0` fails to load with "the number of subsignatures doesn't match the
    /// IDs" while `0:1&1` loads, so the reference is the number BEFORE the
    /// colon; and `0:1&1` then requires both subsignatures to match, so the
    /// reference is live rather than inert. Everything after the colon is
    /// discarded.
    fn skip_colon_suffix(&mut self) {
        if self.peek() != Some(b':') {
            return;
        }
        self.i += 1;
        // Discard everything up to the next operator. The suffix is not always
        // numeric: two live `.lnk` signatures carry the *header bytes* they
        // match on there (`0:4C202020011402`), so stopping at the first
        // non-digit would leave the rest of it to be parsed as an expression.
        while !matches!(self.peek(), None | Some(b'&' | b'|' | b')')) {
            self.i += 1;
        }
    }

    fn cmp(&mut self) -> Option<Cmp> {
        let c = match self.peek()? {
            b'=' => Cmp::Eq,
            b'>' => Cmp::Gt,
            b'<' => Cmp::Lt,
            _ => return None,
        };
        self.i += 1;
        // `==` for equality: not the documented spelling, but a live signature
        // (`Win.Trojan.DownloadGuide-6335034-0`) writes `(8==9)` and it loads,
        // so the second `=` is absorbed rather than left to fail the parse.
        if c == Cmp::Eq && self.peek() == Some(b'=') {
            self.i += 1;
        }
        Some(c)
    }

    /// Parse `x` or `x,y` after a comparison operator.
    fn count_args(&mut self) -> Option<(u32, Option<u32>)> {
        let x = self.count()?;
        if self.peek() == Some(b',') {
            self.i += 1;
            // A trailing comma with no second count (`0=2,&1&2` in
            // `Unix.Trojan.Elknot-2`) is tolerated and means the same as no
            // comma at all.
            return Some((x, self.count()));
        }
        Some((x, None))
    }

    /// A count: past `u32` no count of matches is ever reached, so it is
    /// clamped, not cut to its low bits.
    fn count(&mut self) -> Option<u32> {
        self.number().map(|n| u32::try_from(n).unwrap_or(u32::MAX))
    }

    fn number(&mut self) -> Option<u64> {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        if self.i == start {
            return None;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse()
            .ok()
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parentheses nest as deep as the parser's own recursion allows: a
    /// hundred thousand of them are refused, a few dozen parse.
    #[test]
    fn a_deeply_nested_expression_is_refused_not_a_stack_overflow() {
        let nest = |n: usize| format!("{}0{}", "(".repeat(n), ")".repeat(n));
        assert!(parse_expr(&nest(40)).is_some());
        assert!(parse_expr(&nest(100_000)).is_none());
    }

    /// Body counts are saturated by the scan, so two of them can sum past
    /// `u32`: the group's total is capped, not wrapped or a panic.
    #[test]
    fn a_group_of_saturated_counts_compares_as_a_large_total() {
        let n = Node::GroupCmp(vec![0, 1], Cmp::Gt, 5, None);
        assert!(n.eval(&|_| u32::MAX));
        let n = Node::GroupCmp(vec![0, 1], Cmp::Lt, 5, None);
        assert!(!n.eval(&|_| u32::MAX));
    }

    /// A `:`-suffixed subsignature reference means the number before the colon,
    /// and the reference stays live. Established against clamscan, not guessed:
    /// see [`Parser::skip_colon_suffix`].
    #[test]
    fn a_colon_suffix_on_a_subsig_reference_is_discarded() {
        let plain = parse_expr("0&1").expect("baseline");
        let colon = parse_expr("0:1&1").expect("a colon suffix must parse");
        for a in 0..2u32 {
            for b in 0..2u32 {
                let c = [a, b];
                assert_eq!(
                    colon.eval(&|i| c[i]),
                    plain.eval(&|i| c[i]),
                    "`0:1&1` must behave exactly as `0&1` for counts {c:?}"
                );
            }
        }
        // And the whole live signature that motivated this parses.
        let real = parse_expr("0:0&((1>20&2>10&3)|(4))").expect("the daily signature");
        for id in 0..5 {
            assert!(real.any_id(&|i| i == id), "subsignature {id} referenced");
        }
        assert!(real.ids_within(5));
        // Subsig 0 alone is not enough; 0 plus the right-hand branch is.
        assert!(!real.eval(&|i| u32::from(i == 0)));
        assert!(real.eval(&|i| u32::from(i == 0 || i == 4)));
    }

    /// `&` and `|` mixed without parentheses, as clamscan groups them.
    #[test]
    fn mixed_operators_group_from_the_right_outside_parentheses_and_from_the_left_inside() {
        let same = |a: &str, b: &str| {
            let (na, nb) = (parse_expr(a).unwrap(), parse_expr(b).unwrap());
            for bits in 0..16u32 {
                let count = |i: usize| bits >> i & 1;
                assert_eq!(na.eval(&count), nb.eval(&count), "{a} as {b}: {bits:04b}");
            }
        };
        same("0&1|2", "0&(1|2)");
        same("0|1&2", "0|(1&2)");
        same("0&1&2|3", "0&(1&(2|3))");
        same("0|1|2&3", "0|(1|(2&3))");
        same("(0&1|2)", "(0&1)|2");
        same("(0|1&2)", "(0|1)&2");
        same("(0|1|2&3)", "((0|1)|2)&3");
        same("3|(0|1&2)", "3|((0|1)&2)");
    }

    /// Alternating operators build a tree as deep as parentheses do.
    #[test]
    fn many_changes_of_operator_are_refused() {
        assert!(parse_expr(&format!("0{}", "&1|0".repeat(20))).is_some());
        assert!(parse_expr(&format!("0{}", "&1|0".repeat(100_000))).is_none());
        assert!(parse_expr(&format!("0{}", "&1".repeat(1_000))).is_some());
    }

    /// The count of a group that holds an `&` or a comparison, as clamscan has
    /// it for each of these.
    #[test]
    fn a_counted_group_takes_nothing_from_a_part_that_fails() {
        let holds = |e: &str, c: [u32; 3]| parse_expr(e).unwrap().eval(&|i| c[i]);
        assert!(!holds("(0&1)>0", [3, 0, 0]));
        assert!(holds("(0&1)>0", [1, 1, 0]));
        assert!(holds("(0&1)=0", [3, 0, 0]));
        assert!(!holds("(0&1)<4", [3, 1, 0]));
        assert!(holds("(0&1)<4", [9, 0, 0]));
        assert!(!holds("(0>2|1)>1", [2, 1, 0]));
        assert!(holds("(0>2|1)>3", [3, 1, 0]));
        assert!(!holds("((0&1)>2|2)>1", [1, 1, 1]));
        // Two different subsignatures, not one named twice.
        assert!(!holds("(0|0)>1,2", [2, 0, 0]));
        assert!(holds("(0|1&2)>2,3", [1, 1, 1]));
    }

    /// Whether some 0/1 count of the `unk` subsignatures makes `node` hold.
    fn brute_satisfiable(node: &Node, base: &[u32], unk: &[usize]) -> bool {
        for mask in 0u32..(1u32 << unk.len()) {
            let mut c = base.to_vec();
            for (bit, &i) in unk.iter().enumerate() {
                c[i] = (mask >> bit) & 1;
            }
            if node.eval(&|i| c.get(i).copied().unwrap_or(0)) {
                return true;
            }
        }
        false
    }

    fn check(expr: &str, base: &[u32], unk: &[usize]) {
        let node = parse_expr(expr).unwrap();
        let is_unknown = |i: usize| unk.contains(&i).then_some(1);
        let over = node.can_be_true(&|i| base.get(i).copied().unwrap_or(0), &is_unknown);
        let exact = brute_satisfiable(&node, base, unk);
        // Sound: whenever truly satisfiable, the over-approximation must say so.
        assert!(
            over || !exact,
            "expr `{expr}` base={base:?} unk={unk:?}: pruned a satisfiable expr (FN!)"
        );
    }

    #[test]
    fn gate_never_prunes_satisfiable() {
        // Absent required AND-body → unsatisfiable regardless of the PCRE.
        let node = parse_expr("0&1").unwrap();
        assert!(!node.can_be_true(&|_| 0, &|i| (i == 1).then_some(1))); // subsig0 absent
        assert!(node.can_be_true(&|i| (i == 0) as u32, &|i| (i == 1).then_some(1))); // subsig0 present
        // OR keeps it satisfiable through the unknown branch.
        let n2 = parse_expr("(0&1)|2").unwrap();
        assert!(n2.can_be_true(&|_| 0, &|i| (i == 2).then_some(1)));
    }

    /// A PCRE subsig with `g` counts every match, so a count threshold above 1
    /// on it is satisfiable before it runs.
    #[test]
    fn gate_keeps_a_count_an_unknown_can_reach() {
        let node = parse_expr("0&1>3").unwrap();
        let present = |i: usize| (i == 0) as u32;
        assert!(!node.can_be_true(&present, &|i| (i == 1).then_some(1)));
        assert!(node.can_be_true(&present, &|i| (i == 1).then_some(u32::MAX)));
        let group = parse_expr("0&(1|2)>5").unwrap();
        assert!(!group.can_be_true(&present, &|i| (i > 0).then_some(1)));
        assert!(group.can_be_true(&present, &|i| (i == 1).then_some(u32::MAX).or((i == 2).then_some(1))));
    }

    /// A count past `u32` is one no object reaches; cut to its low bits,
    /// `4294967296` was `0` and `>` it held for any present subsignature.
    #[test]
    fn a_count_past_u32_is_not_cut_to_its_low_bits() {
        let one = |_: usize| 1u32;
        assert!(!parse_expr("0>4294967296").unwrap().eval(&one));
        assert!(parse_expr("0<4294967296").unwrap().eval(&one));
        assert!(!parse_expr("(0|1)>4294967297,2").unwrap().eval(&one));
    }

    #[test]
    fn gate_matches_brute_force() {
        // Exhaustively cross-check the over-approximation against brute force on
        // a range of shapes, including `<`/`=` counts and grouped thresholds.
        for base in [[0u32, 0, 0, 0], [1, 0, 1, 0], [0, 2, 0, 3], [1, 1, 1, 1]] {
            for unk in [
                vec![],
                vec![1],
                vec![3],
                vec![1, 3],
                vec![0, 1, 2, 3],
            ] {
                check("0&1&2&3", &base, &unk);
                check("(0|1)&(2|3)", &base, &unk);
                check("0&1<1", &base, &unk); // subsig1 count must be < 1 (i.e. 0)
                check("(0|1|2|3)>2", &base, &unk);
                check("(0|1|2|3)=1", &base, &unk);
                check("((0|1)&2)|(3=0)", &base, &unk);
                check("(0&1)=0", &base, &unk);
                check("(0>1&(1|3))>2,2", &base, &unk);
            }
        }
    }
}

