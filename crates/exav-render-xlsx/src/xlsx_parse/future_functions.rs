// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The functions Excel stores under a version prefix, and the save-time pass
//! that writes formula text the way Excel does: `_xlfn.` before every function
//! newer than Excel 2007, `_xlfn._xlws.` before the worksheet ones, `_xlpm.`
//! before the names a `LET` or `LAMBDA` binds, and `_xleta.` before a function
//! passed by name to a lambda helper unless a defined name in scope shares
//! its name. [`display_formula`] is the reverse, for formula text shown to
//! people.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::xlsx_model::DefinedName;
use crate::xlsx_model::addr::{MAX_COLS, MAX_ROWS, SheetId};

use crate::xlsx_parse::formula::{MAX_FORMULA_BYTES, skip_brackets, skip_quoted};

/// every function Excel writes behind `_xlfn.`, upper case and sorted.
const FUTURE_FUNCTIONS: &[&str] = &[
    "ACOT",
    "ACOTH",
    "AGGREGATE",
    "ANCHORARRAY",
    "ARABIC",
    "ARRAYTOTEXT",
    "BASE",
    "BETA.DIST",
    "BETA.INV",
    "BINOM.DIST",
    "BINOM.DIST.RANGE",
    "BINOM.INV",
    "BITAND",
    "BITLSHIFT",
    "BITOR",
    "BITRSHIFT",
    "BITXOR",
    "BYCOL",
    "BYROW",
    "CEILING.MATH",
    "CEILING.PRECISE",
    "CHISQ.DIST",
    "CHISQ.DIST.RT",
    "CHISQ.INV",
    "CHISQ.INV.RT",
    "CHISQ.TEST",
    "CHOOSECOLS",
    "CHOOSEROWS",
    "COMBINA",
    "CONCAT",
    "CONFIDENCE.NORM",
    "CONFIDENCE.T",
    "COT",
    "COTH",
    "COVARIANCE.P",
    "COVARIANCE.S",
    "CSC",
    "CSCH",
    "DAYS",
    "DECIMAL",
    "DROP",
    "ECMA.CEILING",
    "ENCODEURL",
    "ERF.PRECISE",
    "ERFC.PRECISE",
    "EXPAND",
    "EXPON.DIST",
    "F.DIST",
    "F.DIST.RT",
    "F.INV",
    "F.INV.RT",
    "F.TEST",
    "FIELDVALUE",
    "FILTER",
    "FILTERXML",
    "FLOOR.MATH",
    "FLOOR.PRECISE",
    "FORECAST.ETS",
    "FORECAST.ETS.CONFINT",
    "FORECAST.ETS.SEASONALITY",
    "FORECAST.ETS.STAT",
    "FORECAST.LINEAR",
    "FORMULATEXT",
    "GAMMA",
    "GAMMA.DIST",
    "GAMMA.INV",
    "GAMMALN.PRECISE",
    "GAUSS",
    "GROUPBY",
    "HSTACK",
    "HYPGEOM.DIST",
    "IFNA",
    "IFS",
    "IMAGE",
    "IMCOSH",
    "IMCOT",
    "IMCSC",
    "IMCSCH",
    "IMSEC",
    "IMSECH",
    "IMSINH",
    "IMTAN",
    "ISFORMULA",
    "ISO.CEILING",
    "ISOMITTED",
    "ISOWEEKNUM",
    "LAMBDA",
    "LET",
    "LOGNORM.DIST",
    "LOGNORM.INV",
    "MAKEARRAY",
    "MAP",
    "MAXIFS",
    "MINIFS",
    "MODE.MULT",
    "MODE.SNGL",
    "MUNIT",
    "NEGBINOM.DIST",
    "NETWORKDAYS.INTL",
    "NORM.DIST",
    "NORM.INV",
    "NORM.S.DIST",
    "NORM.S.INV",
    "NUMBERVALUE",
    "PDURATION",
    "PERCENTILE.EXC",
    "PERCENTILE.INC",
    "PERCENTOF",
    "PERCENTRANK.EXC",
    "PERCENTRANK.INC",
    "PERMUTATIONA",
    "PHI",
    "PIVOTBY",
    "POISSON.DIST",
    "QUARTILE.EXC",
    "QUARTILE.INC",
    "QUERYSTRING",
    "RANDARRAY",
    "RANK.AVG",
    "RANK.EQ",
    "REDUCE",
    "REGEXEXTRACT",
    "REGEXREPLACE",
    "REGEXTEST",
    "RRI",
    "SCAN",
    "SEC",
    "SECH",
    "SEQUENCE",
    "SHEET",
    "SHEETS",
    "SINGLE",
    "SKEW.P",
    "SORT",
    "SORTBY",
    "STDEV.P",
    "STDEV.S",
    "STOCKHISTORY",
    "SWITCH",
    "T.DIST",
    "T.DIST.2T",
    "T.DIST.RT",
    "T.INV",
    "T.INV.2T",
    "T.TEST",
    "TAKE",
    "TEXTAFTER",
    "TEXTBEFORE",
    "TEXTJOIN",
    "TEXTSPLIT",
    "TOCOL",
    "TOROW",
    "TRIMRANGE",
    "UNICHAR",
    "UNICODE",
    "UNIQUE",
    "VALUETOTEXT",
    "VAR.P",
    "VAR.S",
    "VSTACK",
    "WEBSERVICE",
    "WEIBULL.DIST",
    "WORKDAY.INTL",
    "WRAPCOLS",
    "WRAPROWS",
    "XLOOKUP",
    "XMATCH",
    "XOR",
    "Z.TEST",
];

/// every other Excel worksheet function, upper case and sorted. a call of one
/// of these or of a future function stays a function call even where a `LET`
/// or `LAMBDA` binds the same name.
const CLASSIC_FUNCTIONS: &[&str] = &[
    "ABS",
    "ACCRINT",
    "ACCRINTM",
    "ACOS",
    "ACOSH",
    "ADDRESS",
    "AMORDEGRC",
    "AMORLINC",
    "AND",
    "AREAS",
    "ASC",
    "ASIN",
    "ASINH",
    "ATAN",
    "ATAN2",
    "ATANH",
    "AVEDEV",
    "AVERAGE",
    "AVERAGEA",
    "AVERAGEIF",
    "AVERAGEIFS",
    "BAHTTEXT",
    "BESSELI",
    "BESSELJ",
    "BESSELK",
    "BESSELY",
    "BETADIST",
    "BETAINV",
    "BIN2DEC",
    "BIN2HEX",
    "BIN2OCT",
    "BINOMDIST",
    "CALL",
    "CEILING",
    "CELL",
    "CHAR",
    "CHIDIST",
    "CHIINV",
    "CHITEST",
    "CHOOSE",
    "CLEAN",
    "CODE",
    "COLUMN",
    "COLUMNS",
    "COMBIN",
    "COMPLEX",
    "CONCATENATE",
    "CONFIDENCE",
    "CONVERT",
    "COPILOT",
    "CORREL",
    "COS",
    "COSH",
    "COUNT",
    "COUNTA",
    "COUNTBLANK",
    "COUNTIF",
    "COUNTIFS",
    "COUPDAYBS",
    "COUPDAYS",
    "COUPDAYSNC",
    "COUPNCD",
    "COUPNUM",
    "COUPPCD",
    "COVAR",
    "CRITBINOM",
    "CUBEKPIMEMBER",
    "CUBEMEMBER",
    "CUBEMEMBERPROPERTY",
    "CUBERANKEDMEMBER",
    "CUBESET",
    "CUBESETCOUNT",
    "CUBEVALUE",
    "CUMIPMT",
    "CUMPRINC",
    "DATE",
    "DATEDIF",
    "DATEVALUE",
    "DAVERAGE",
    "DAY",
    "DAYS360",
    "DB",
    "DBCS",
    "DCOUNT",
    "DCOUNTA",
    "DDB",
    "DEC2BIN",
    "DEC2HEX",
    "DEC2OCT",
    "DEGREES",
    "DELTA",
    "DETECTLANGUAGE",
    "DEVSQ",
    "DGET",
    "DISC",
    "DMAX",
    "DMIN",
    "DOLLAR",
    "DOLLARDE",
    "DOLLARFR",
    "DPRODUCT",
    "DSTDEV",
    "DSTDEVP",
    "DSUM",
    "DURATION",
    "DVAR",
    "DVARP",
    "EDATE",
    "EFFECT",
    "EOMONTH",
    "ERF",
    "ERFC",
    "ERROR.TYPE",
    "EUROCONVERT",
    "EVEN",
    "EXACT",
    "EXP",
    "EXPONDIST",
    "FACT",
    "FACTDOUBLE",
    "FALSE",
    "FDIST",
    "FIND",
    "FINDB",
    "FINV",
    "FISHER",
    "FISHERINV",
    "FIXED",
    "FLOOR",
    "FORECAST",
    "FREQUENCY",
    "FTEST",
    "FV",
    "FVSCHEDULE",
    "GAMMADIST",
    "GAMMAINV",
    "GAMMALN",
    "GCD",
    "GEOMEAN",
    "GESTEP",
    "GETPIVOTDATA",
    "GROWTH",
    "HARMEAN",
    "HEX2BIN",
    "HEX2DEC",
    "HEX2OCT",
    "HLOOKUP",
    "HOUR",
    "HYPERLINK",
    "HYPGEOMDIST",
    "IF",
    "IFERROR",
    "IMABS",
    "IMAGINARY",
    "IMARGUMENT",
    "IMCONJUGATE",
    "IMCOS",
    "IMDIV",
    "IMEXP",
    "IMLN",
    "IMLOG10",
    "IMLOG2",
    "IMPOWER",
    "IMPRODUCT",
    "IMREAL",
    "IMSIN",
    "IMSQRT",
    "IMSUB",
    "IMSUM",
    "INDEX",
    "INDIRECT",
    "INFO",
    "INT",
    "INTERCEPT",
    "INTRATE",
    "IPMT",
    "IRR",
    "ISBLANK",
    "ISERR",
    "ISERROR",
    "ISEVEN",
    "ISLOGICAL",
    "ISNA",
    "ISNONTEXT",
    "ISNUMBER",
    "ISODD",
    "ISPMT",
    "ISREF",
    "ISTEXT",
    "JIS",
    "KURT",
    "LARGE",
    "LCM",
    "LEFT",
    "LEFTB",
    "LEN",
    "LENB",
    "LINEST",
    "LN",
    "LOG",
    "LOG10",
    "LOGEST",
    "LOGINV",
    "LOGNORMDIST",
    "LOOKUP",
    "LOWER",
    "MATCH",
    "MAX",
    "MAXA",
    "MDETERM",
    "MDURATION",
    "MEDIAN",
    "MID",
    "MIDB",
    "MIN",
    "MINA",
    "MINUTE",
    "MINVERSE",
    "MIRR",
    "MMULT",
    "MOD",
    "MODE",
    "MONTH",
    "MROUND",
    "MULTINOMIAL",
    "N",
    "NA",
    "NEGBINOMDIST",
    "NETWORKDAYS",
    "NOMINAL",
    "NORMDIST",
    "NORMINV",
    "NORMSDIST",
    "NORMSINV",
    "NOT",
    "NOW",
    "NPER",
    "NPV",
    "OCT2BIN",
    "OCT2DEC",
    "OCT2HEX",
    "ODD",
    "ODDFPRICE",
    "ODDFYIELD",
    "ODDLPRICE",
    "ODDLYIELD",
    "OFFSET",
    "OR",
    "PEARSON",
    "PERCENTILE",
    "PERCENTRANK",
    "PERMUT",
    "PHONETIC",
    "PI",
    "PMT",
    "POISSON",
    "POWER",
    "PPMT",
    "PRICE",
    "PRICEDISC",
    "PRICEMAT",
    "PROB",
    "PRODUCT",
    "PROPER",
    "PV",
    "PY",
    "QUARTILE",
    "QUOTIENT",
    "RADIANS",
    "RAND",
    "RANDBETWEEN",
    "RANK",
    "RATE",
    "RECEIVED",
    "REGISTER.ID",
    "REPLACE",
    "REPLACEB",
    "REPT",
    "RIGHT",
    "RIGHTB",
    "ROMAN",
    "ROUND",
    "ROUNDDOWN",
    "ROUNDUP",
    "ROW",
    "ROWS",
    "RSQ",
    "RTD",
    "SEARCH",
    "SEARCHB",
    "SECOND",
    "SERIESSUM",
    "SIGN",
    "SIN",
    "SINH",
    "SKEW",
    "SLN",
    "SLOPE",
    "SMALL",
    "SQRT",
    "SQRTPI",
    "STANDARDIZE",
    "STDEV",
    "STDEVA",
    "STDEVP",
    "STDEVPA",
    "STEYX",
    "SUBSTITUTE",
    "SUBTOTAL",
    "SUM",
    "SUMIF",
    "SUMIFS",
    "SUMPRODUCT",
    "SUMSQ",
    "SUMX2MY2",
    "SUMX2PY2",
    "SUMXMY2",
    "SYD",
    "T",
    "TAN",
    "TANH",
    "TBILLEQ",
    "TBILLPRICE",
    "TBILLYIELD",
    "TDIST",
    "TEXT",
    "TIME",
    "TIMEVALUE",
    "TINV",
    "TODAY",
    "TRANSLATE",
    "TRANSPOSE",
    "TREND",
    "TRIM",
    "TRIMMEAN",
    "TRUE",
    "TRUNC",
    "TTEST",
    "TYPE",
    "UPPER",
    "VALUE",
    "VAR",
    "VARA",
    "VARP",
    "VARPA",
    "VDB",
    "VLOOKUP",
    "WEEKDAY",
    "WEEKNUM",
    "WEIBULL",
    "WORKDAY",
    "XIRR",
    "XNPV",
    "YEAR",
    "YEARFRAC",
    "YIELD",
    "YIELDDISC",
    "YIELDMAT",
    "ZTEST",
];

/// the future functions Excel writes as `_xlfn._xlws.NAME`.
const WORKSHEET_FUNCTIONS: &[&str] = &["FILTER", "SORT"];

const FUNCTION_PREFIX: &str = "_xlfn.";
const WORKSHEET_PREFIX: &str = "_xlws.";
const WORKSHEET_FUNCTION_PREFIX: &str = "_xlfn._xlws.";
const PARAMETER_PREFIX: &str = "_xlpm.";
const ETA_PREFIX: &str = "_xleta.";

/// the argument of a lambda helper that takes its function: the one at an
/// index, or the last of two or more.
#[derive(Clone, Copy)]
enum Callback {
    At(usize),
    Last,
}

/// the functions that take a lambda, with the argument where a bare function
/// name stands for one. Every other argument is data, dimensions or an initial
/// value, where a bare name is a defined name.
const LAMBDA_HELPERS: &[(&str, Callback)] = &[
    ("BYCOL", Callback::At(1)),
    ("BYROW", Callback::At(1)),
    ("GROUPBY", Callback::At(2)),
    ("MAKEARRAY", Callback::At(2)),
    ("MAP", Callback::Last),
    ("PIVOTBY", Callback::At(3)),
    ("REDUCE", Callback::At(2)),
    ("SCAN", Callback::At(2)),
];

/// A workbook's defined names that share a worksheet function's name, with
/// their scopes. Built once per workbook read or save; every formula then
/// takes the [`FormulaNames`] of its scope from it.
#[derive(Debug, Default)]
pub struct DefinedFunctionNames(HashSet<(Option<SheetId>, &'static str)>);

impl DefinedFunctionNames {
    /// The names among `defined` that match a worksheet function, ignoring
    /// ASCII case as Excel does.
    pub fn new(defined: &[DefinedName]) -> Self {
        Self(
            defined
                .iter()
                .filter_map(|name| Some((name.local_sheet, canonical(&name.name)?)))
                .collect(),
        )
    }

    /// The names a formula on `sheet` resolves, or a workbook-scoped name's
    /// formula when `sheet` is `None`: the workbook-scoped names and those
    /// scoped to that sheet.
    pub fn visible_from(&self, sheet: Option<SheetId>) -> FormulaNames<'_> {
        FormulaNames {
            names: (!self.0.is_empty()).then_some(self),
            sheet,
        }
    }
}

/// The defined names one formula resolves that share a worksheet function's
/// name. A bare function name passed to a lambda helper names such a defined
/// name, so it keeps its text. The default resolves none.
#[derive(Debug, Default, Clone, Copy)]
pub struct FormulaNames<'a> {
    names: Option<&'a DefinedFunctionNames>,
    sheet: Option<SheetId>,
}

impl FormulaNames<'_> {
    fn contains(self, function: &'static str) -> bool {
        self.names.is_some_and(|names| {
            names.0.contains(&(None, function))
                || self
                    .sheet
                    .is_some_and(|sheet| names.0.contains(&(Some(sheet), function)))
        })
    }
}

/// `formula` as Excel stores it, resolving bare names against `names`. Text
/// already in that form comes back borrowed, so the pass is idempotent, and
/// so does text the prefixes would push past the formula length limit, which
/// this crate could not read back, or that is already past it.
pub fn excel_formula<'a>(formula: &'a str, names: FormulaNames<'_>) -> Cow<'a, str> {
    if formula.len() > MAX_FORMULA_BYTES || !formula.contains('(') {
        return Cow::Borrowed(formula);
    }
    let tokens = tokenize(formula);
    let mut pass = Pass::new(formula, &tokens, names);
    pass.run();
    let grown = pass
        .edits
        .iter()
        .map(|edit| edit.text.len() - (edit.end - edit.start).min(edit.text.len()))
        .sum::<usize>();
    if formula.len().saturating_add(grown) > MAX_FORMULA_BYTES {
        return Cow::Borrowed(formula);
    }
    splice(formula, &pass.edits)
}

/// `formula` as people read and type it: the storage prefixes `_xlfn.`,
/// `_xlws.`, `_xlpm.` and `_xleta.` dropped from function names and `LET` or
/// `LAMBDA` names, never from string literals, sheet names or structured
/// references. A stripped text is shown only when it [`saves_as`] `formula`
/// with the same `names`, otherwise a text keeping `_xleta.`, otherwise
/// `formula` itself, so the result is idempotent. A leading `=` some producers
/// store is dropped first. Text past the formula length limit comes back as it
/// is; below it the work is linear: one tokenizing pass and at most two rewrites.
pub fn display_formula<'a>(formula: &'a str, names: FormulaNames<'_>) -> Cow<'a, str> {
    let formula = formula.strip_prefix('=').unwrap_or(formula);
    if formula.len() > MAX_FORMULA_BYTES
        || !formula
            .as_bytes()
            .windows(3)
            .any(|window| window.eq_ignore_ascii_case(b"_xl"))
    {
        return Cow::Borrowed(formula);
    }
    let tokens = tokenize(formula);
    let pass = Pass::new(formula, &tokens, names);
    for keep_eta in [false, true] {
        let shown = splice(formula, &pass.unprefixed(keep_eta));
        if matches!(shown, Cow::Borrowed(_)) || saves_as(&shown, formula, names) {
            return shown;
        }
    }
    Cow::Borrowed(formula)
}

/// Whether formula text people typed or were shown saves as exactly `stored`,
/// byte for byte, or as `stored` without the leading `=` some producers keep,
/// resolving bare names against `names`. The one test for
/// showing a text in place of the stored one and for keeping the stored text
/// when that text is committed.
pub fn saves_as(typed: &str, stored: &str, names: FormulaNames<'_>) -> bool {
    let saved = excel_formula(typed, names);
    saved == stored || stored.strip_prefix('=') == Some(&*saved)
}

/// `formula` with the source-ordered `edits` applied.
fn splice<'a>(formula: &'a str, edits: &[Edit]) -> Cow<'a, str> {
    if edits.is_empty() {
        return Cow::Borrowed(formula);
    }
    let mut out = String::with_capacity(formula.len() + 8 * edits.len());
    let mut cursor = 0;
    for edit in edits {
        out.push_str(&formula[cursor..edit.start]);
        out.push_str(edit.text);
        cursor = edit.end;
    }
    out.push_str(&formula[cursor..]);
    Cow::Owned(out)
}

/// `name` without its leading storage prefixes, keeping `_xleta.` when asked
/// and never stripping a name down to nothing.
fn unprefixed(name: &str, keep_eta: bool) -> &str {
    let prefixes: &[&str] = if keep_eta {
        &[FUNCTION_PREFIX, WORKSHEET_PREFIX, PARAMETER_PREFIX]
    } else {
        &[
            FUNCTION_PREFIX,
            WORKSHEET_PREFIX,
            PARAMETER_PREFIX,
            ETA_PREFIX,
        ]
    };
    let mut rest = name;
    while let Some(next) = prefixes
        .iter()
        .find_map(|prefix| strip_prefix(rest, prefix))
        .filter(|next| !next.is_empty())
    {
        rest = next;
    }
    rest
}

/// the canonical spelling of a future function and the prefix it is stored
/// under, matched case-insensitively.
fn future_function(name: &str) -> Option<(&'static str, &'static str)> {
    let index = FUTURE_FUNCTIONS
        .binary_search_by(|probe| compare_upper(probe, name))
        .ok()?;
    let canonical = FUTURE_FUNCTIONS[index];
    let prefix = if WORKSHEET_FUNCTIONS.contains(&canonical) {
        WORKSHEET_FUNCTION_PREFIX
    } else {
        FUNCTION_PREFIX
    };
    Some((canonical, prefix))
}

fn builtin(name: &str) -> bool {
    canonical(name).is_some()
}

/// the canonical spelling of any worksheet function, matched case-insensitively.
fn canonical(name: &str) -> Option<&'static str> {
    match future_function(name) {
        Some((canonical, _)) => Some(canonical),
        None => CLASSIC_FUNCTIONS
            .binary_search_by(|probe| compare_upper(probe, name))
            .ok()
            .map(|index| CLASSIC_FUNCTIONS[index]),
    }
}

/// the spelling of a function passed by name to a lambda helper. `TRUE` and
/// `FALSE` stay the booleans they read as.
fn eta_function(name: &str) -> Option<&'static str> {
    canonical(name).filter(|name| !matches!(*name, "TRUE" | "FALSE"))
}

fn compare_upper(probe: &str, name: &str) -> Ordering {
    probe
        .bytes()
        .cmp(name.bytes().map(|byte| byte.to_ascii_uppercase()))
}

fn strip_prefix<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    name.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &name[prefix.len()..])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Name,
    Open,
    Close,
    Comma,
    BraceOpen,
    BraceClose,
    Bang,
    Colon,
    Bracket,
    Space,
    Other,
}

#[derive(Clone, Copy)]
struct Token {
    kind: Kind,
    start: usize,
    end: usize,
}

/// split formula text into the pieces the pass cares about. string literals,
/// quoted sheet names and bracketed references are single opaque tokens.
fn tokenize(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        let kind = match bytes[index] {
            quote @ (b'"' | b'\'') => {
                index = skip_quoted(source, index, quote);
                Kind::Other
            }
            b'[' => {
                index = skip_brackets(source, index);
                Kind::Bracket
            }
            byte if name_byte(byte) => {
                while index < bytes.len() && name_byte(bytes[index]) {
                    index += 1;
                }
                Kind::Name
            }
            byte if byte.is_ascii_whitespace() => {
                while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                    index += 1;
                }
                Kind::Space
            }
            byte => {
                index += 1;
                match byte {
                    b'(' => Kind::Open,
                    b')' => Kind::Close,
                    b',' => Kind::Comma,
                    b'{' => Kind::BraceOpen,
                    b'}' => Kind::BraceClose,
                    b'!' => Kind::Bang,
                    b':' => Kind::Colon,
                    _ => Kind::Other,
                }
            }
        };
        tokens.push(Token {
            kind,
            start,
            end: index,
        });
    }
    tokens
}

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'$' | b'\\') || !byte.is_ascii()
}

/// a column a range can end on: one to three letters up to `XFD`.
fn column_shaped(text: &str) -> bool {
    let letters = text.strip_prefix('$').unwrap_or(text);
    (1..=3).contains(&letters.len())
        && letters.bytes().all(|byte| byte.is_ascii_alphabetic())
        && letters.bytes().fold(0u32, |column, byte| {
            column * 26 + u32::from(byte.to_ascii_uppercase() - b'A' + 1)
        }) <= MAX_COLS
}

/// a name a `LET` or `LAMBDA` may bind: not a number, boolean, A1 or R1C1
/// reference, and free of `$`.
fn parameter_name(text: &str) -> bool {
    let Some(&first) = text.as_bytes().first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b'\\') || !first.is_ascii())
        || text.contains('$')
        || text.eq_ignore_ascii_case("TRUE")
        || text.eq_ignore_ascii_case("FALSE")
    {
        return false;
    }
    let letters = text.bytes().take_while(u8::is_ascii_alphabetic).count();
    let (column, row) = text.split_at(letters);
    let cell = column_shaped(column)
        && !row.is_empty()
        && row.bytes().all(|byte| byte.is_ascii_digit())
        && row
            .parse::<u32>()
            .is_ok_and(|row| (1..=MAX_ROWS).contains(&row));
    !cell && !r1c1_shaped(text)
}

/// `RnCn` with either number left out, as in `R1C1`, `RC2` or `RC`.
fn r1c1_shaped(text: &str) -> bool {
    let Some(rest) = strip_prefix(text, "R") else {
        return false;
    };
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    strip_prefix(rest, "C").is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
}

/// text to put in place of `start..end` of the source.
struct Edit {
    start: usize,
    end: usize,
    text: &'static str,
}

#[derive(Clone, Copy)]
enum Binder {
    Let,
    Lambda,
}

/// what the walk does on reaching a token, besides rewriting it.
#[derive(Default)]
enum Action {
    #[default]
    None,
    /// a name a binder declares: prefix it and bring it into scope, at once
    /// or on reaching the given token.
    Declare { visible_at: Option<usize> },
    /// a `LET` value ends here, so its name comes into scope.
    Bring(String),
    /// a binder closes here, so the scope drops back to this many names.
    Close(usize),
}

/// one flat left-to-right walk over the tokens, so edits come out in source
/// order and nesting costs no stack.
struct Pass<'a> {
    source: &'a str,
    tokens: &'a [Token],
    /// the closing token of every opening parenthesis or brace, paired on one
    /// stack so pairs nest; a close that does not match the innermost open
    /// pairs with nothing.
    partners: Vec<Option<usize>>,
    actions: Vec<Action>,
    /// the lower-cased names bound by every enclosing `LET` and `LAMBDA`,
    /// innermost last, with how often each is bound.
    scopes: Vec<String>,
    bound: HashMap<String, usize>,
    /// the name tokens that are the whole callback argument of a lambda helper.
    eta: Vec<bool>,
    /// the defined names a bare callback name may stand for.
    names: FormulaNames<'a>,
    edits: Vec<Edit>,
}

impl<'a> Pass<'a> {
    fn new(source: &'a str, tokens: &'a [Token], names: FormulaNames<'a>) -> Self {
        let mut partners = vec![None; tokens.len()];
        let mut open = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            let opening = match token.kind {
                Kind::Open | Kind::BraceOpen => {
                    open.push(index);
                    continue;
                }
                Kind::Close => Kind::Open,
                Kind::BraceClose => Kind::BraceOpen,
                _ => continue,
            };
            if let Some(&top) = open.last()
                && tokens[top].kind == opening
            {
                open.pop();
                partners[top] = Some(index);
            }
        }
        Self {
            source,
            tokens,
            partners,
            actions: std::iter::repeat_with(Action::default)
                .take(tokens.len())
                .collect(),
            scopes: Vec::new(),
            bound: HashMap::new(),
            eta: vec![false; tokens.len()],
            names,
            edits: Vec::new(),
        }
    }

    /// the edits that drop the storage prefixes of every name outside a sheet
    /// qualifier or structured reference.
    fn unprefixed(&self, keep_eta: bool) -> Vec<Edit> {
        self.tokens
            .iter()
            .enumerate()
            .filter(|&(index, token)| {
                token.kind == Kind::Name && !self.qualified(index) && !self.next_to_bracket(index)
            })
            .filter_map(|(_, token)| {
                let text = &self.source[token.start..token.end];
                let cut = text.len() - unprefixed(text, keep_eta).len();
                (cut > 0).then_some(Edit {
                    start: token.start,
                    end: token.start + cut,
                    text: "",
                })
            })
            .collect()
    }

    fn run(&mut self) {
        for index in 0..self.tokens.len() {
            match std::mem::take(&mut self.actions[index]) {
                Action::None => self.term(index),
                Action::Declare { visible_at } => self.declare(index, visible_at),
                Action::Bring(name) => self.bring(name),
                Action::Close(frame) => {
                    for name in self.scopes.drain(frame..) {
                        if let Some(count) = self.bound.get_mut(&name) {
                            *count -= 1;
                            if *count == 0 {
                                self.bound.remove(&name);
                            }
                        }
                    }
                }
            }
        }
    }

    fn bring(&mut self, name: String) {
        *self.bound.entry(name.clone()).or_default() += 1;
        self.scopes.push(name);
    }

    /// rewrite the token at `index`.
    fn term(&mut self, index: usize) {
        let token = self.tokens[index];
        if token.kind != Kind::Name || self.qualified(index) {
            return;
        }
        let text = &self.source[token.start..token.end];
        let parameter = strip_prefix(text, PARAMETER_PREFIX);
        let call = self.kind(index + 1) == Some(Kind::Open);
        let used = if call {
            !builtin(parameter.unwrap_or(text))
        } else {
            !self.reference_part(index, text)
        };
        if used && self.is_bound(text) {
            if parameter.is_none() {
                self.insert(token.start, PARAMETER_PREFIX);
            }
            return;
        }
        if !call {
            if self.eta[index]
                && let Some(name) = eta_function(text)
                && !self.names.contains(name)
            {
                self.insert(token.start, ETA_PREFIX);
                self.edits.push(Edit {
                    start: token.start,
                    end: token.end,
                    text: name,
                });
            }
            return;
        }
        let bare = match strip_prefix(text, FUNCTION_PREFIX) {
            Some(rest) => strip_prefix(rest, WORKSHEET_PREFIX).unwrap_or(rest),
            None => {
                if let Some((canonical, prefix)) = future_function(text) {
                    self.insert(token.start, prefix);
                    self.edits.push(Edit {
                        start: token.start,
                        end: token.end,
                        text: canonical,
                    });
                }
                text
            }
        };
        let binder = if bare.eq_ignore_ascii_case("LET") {
            Binder::Let
        } else if bare.eq_ignore_ascii_case("LAMBDA") {
            Binder::Lambda
        } else {
            if let Ok(helper) =
                LAMBDA_HELPERS.binary_search_by(|(probe, _)| compare_upper(probe, bare))
                && let Some(close) = self.partners[index + 1]
            {
                let arguments = self.arguments(index + 1, close);
                let slot = match LAMBDA_HELPERS[helper].1 {
                    Callback::At(slot) => Some(slot),
                    Callback::Last => arguments.len().checked_sub(1).filter(|&last| last > 0),
                };
                if let Some(at) = slot
                    .and_then(|slot| arguments.get(slot))
                    .and_then(|&(lo, hi)| self.single(lo, hi))
                {
                    self.eta[at] = true;
                }
            }
            return;
        };
        if let Some(close) = self.partners[index + 1] {
            let arguments = self.arguments(index + 1, close);
            self.bind(binder, &arguments, close);
        }
    }

    fn kind(&self, index: usize) -> Option<Kind> {
        self.tokens.get(index).map(|token| token.kind)
    }

    /// the `steps`-th token after `index`, not counting whitespace.
    fn after(&self, index: usize, steps: usize) -> Option<usize> {
        let mut at = index;
        for _ in 0..steps {
            at += 1;
            if self.kind(at) == Some(Kind::Space) {
                at += 1;
            }
        }
        (at < self.tokens.len()).then_some(at)
    }

    /// the `steps`-th token before `index`, not counting whitespace.
    fn before(&self, index: usize, steps: usize) -> Option<usize> {
        let mut at = index;
        for _ in 0..steps {
            at = at.checked_sub(1)?;
            if self.kind(at) == Some(Kind::Space) {
                at = at.checked_sub(1)?;
            }
        }
        Some(at)
    }

    fn kind_after(&self, index: usize, steps: usize) -> Option<Kind> {
        self.after(index, steps).and_then(|at| self.kind(at))
    }

    fn kind_before(&self, index: usize, steps: usize) -> Option<Kind> {
        self.before(index, steps).and_then(|at| self.kind(at))
    }

    /// a sheet name before `!` or starting a `First:Last!` span, or a name
    /// scoped to a sheet after it.
    fn qualified(&self, index: usize) -> bool {
        self.kind_after(index, 1) == Some(Kind::Bang)
            || self.kind_before(index, 1) == Some(Kind::Bang)
            || (self.kind_after(index, 1) == Some(Kind::Colon)
                && self.kind_after(index, 2) == Some(Kind::Name)
                && self.kind_after(index, 3) == Some(Kind::Bang))
    }

    /// a table name or R1C1 axis right next to its bracket, or one end of a
    /// whole column range such as `A:A`.
    fn reference_part(&self, index: usize, text: &str) -> bool {
        if self.next_to_bracket(index) {
            return true;
        }
        if !column_shaped(text) {
            return false;
        }
        let column = |at: Option<usize>| {
            at.is_some_and(|at| {
                let token = self.tokens[at];
                token.kind == Kind::Name
                    && self.kind(at + 1) != Some(Kind::Open)
                    && column_shaped(&self.source[token.start..token.end])
            })
        };
        (self.kind_after(index, 1) == Some(Kind::Colon) && column(self.after(index, 2)))
            || (self.kind_before(index, 1) == Some(Kind::Colon) && column(self.before(index, 2)))
    }

    /// a table name or R1C1 axis right next to its bracket.
    fn next_to_bracket(&self, index: usize) -> bool {
        self.kind(index + 1) == Some(Kind::Bracket)
            || index
                .checked_sub(1)
                .is_some_and(|before| self.kind(before) == Some(Kind::Bracket))
    }

    fn is_bound(&self, text: &str) -> bool {
        if self.bound.is_empty() {
            return false;
        }
        let bare = strip_prefix(text, PARAMETER_PREFIX)
            .unwrap_or(text)
            .to_lowercase();
        self.bound.contains_key(&bare)
    }

    fn insert(&mut self, at: usize, text: &'static str) {
        self.edits.push(Edit {
            start: at,
            end: at,
            text,
        });
    }

    /// the top-level argument token ranges inside the parentheses at `open`
    /// and `close`, stepping over nested groups whole.
    fn arguments(&self, open: usize, close: usize) -> Vec<(usize, usize)> {
        let mut arguments = Vec::new();
        let mut start = open + 1;
        let mut index = open + 1;
        while index < close {
            match self.tokens[index].kind {
                Kind::Open | Kind::BraceOpen => {
                    index = self.partners[index]
                        .filter(|&partner| partner < close)
                        .unwrap_or(index);
                }
                Kind::Comma => {
                    arguments.push((start, index));
                    start = index + 1;
                }
                _ => {}
            }
            index += 1;
        }
        arguments.push((start, close));
        arguments
    }

    /// queue the scope changes of one `LET` or `LAMBDA` for the walk. one slot
    /// that is not a valid name leaves every argument a plain expression,
    /// since Excel refuses such a formula.
    fn bind(&mut self, binder: Binder, arguments: &[(usize, usize)], close: usize) {
        let Some((_, names)) = arguments.split_last() else {
            return;
        };
        let (pairs, _) = names.as_chunks::<2>();
        let slots = match binder {
            Binder::Lambda => names
                .iter()
                .map(|&(lo, hi)| self.parameter(lo, hi).map(|slot| (slot, None)))
                .collect::<Option<Vec<_>>>(),
            Binder::Let => pairs
                .iter()
                .map(|&[(lo, hi), (_, value_hi)]| {
                    self.parameter(lo, hi).map(|slot| (slot, Some(value_hi)))
                })
                .collect::<Option<Vec<_>>>(),
        };
        let Some(slots) = slots else {
            return;
        };
        for (slot, visible_at) in slots {
            self.actions[slot] = Action::Declare { visible_at };
        }
        self.actions[close] = Action::Close(self.scopes.len());
    }

    /// the token a binding argument holds, when it is a single name Excel
    /// accepts as a parameter.
    fn parameter(&self, lo: usize, hi: usize) -> Option<usize> {
        let index = self.single(lo, hi)?;
        let token = self.tokens[index];
        let text = &self.source[token.start..token.end];
        parameter_name(strip_prefix(text, PARAMETER_PREFIX).unwrap_or(text)).then_some(index)
    }

    /// the one name token an argument holds, whitespace aside.
    fn single(&self, lo: usize, hi: usize) -> Option<usize> {
        let mut tokens = (lo..hi).filter(|&index| self.tokens[index].kind != Kind::Space);
        let index = tokens.next()?;
        (tokens.next().is_none() && self.tokens[index].kind == Kind::Name).then_some(index)
    }

    /// prefix the name a binder declares at `index` when it is still bare,
    /// and bring it into scope now or once its value ends.
    fn declare(&mut self, index: usize, visible_at: Option<usize>) {
        let token = self.tokens[index];
        let text = &self.source[token.start..token.end];
        let bare = match strip_prefix(text, PARAMETER_PREFIX) {
            Some(rest) => rest,
            None => {
                self.insert(token.start, PARAMETER_PREFIX);
                text
            }
        };
        let name = bare.to_lowercase();
        match visible_at {
            Some(at) => self.actions[at] = Action::Bring(name),
            None => self.bring(name),
        }
    }
}

