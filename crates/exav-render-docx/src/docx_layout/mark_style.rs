// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::docx_layout::revision_colors::{CHANGE_BAR_COLOR, CHANGE_BAR_WIDTH_PX};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum MarkColor {
    Value(&'static str),
    Author,
}

impl MarkColor {
    pub(crate) fn resolve(self, author: Option<&str>) -> Option<&str> {
        match self {
            Self::Value(value) => Some(value),
            Self::Author => author,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum LineStyle {
    Solid,
    Double,
    Dotted,
    Dashed,
    Wavy,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Line {
    pub(crate) style: Option<LineStyle>,
    pub(crate) color: Option<MarkColor>,
    pub(crate) width: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Backdrop {
    pub(crate) color: MarkColor,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct MarginBar {
    pub(crate) color: Option<MarkColor>,
    pub(crate) width: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BarPaint {
    pub(crate) color: &'static str,
    pub(crate) width: f64,
}

impl MarginBar {
    fn paint(self) -> BarPaint {
        let color = match self.color {
            Some(MarkColor::Value(color)) => color,
            Some(MarkColor::Author) | None => CHANGE_BAR_COLOR,
        };
        BarPaint {
            color,
            width: self.width.unwrap_or(CHANGE_BAR_WIDTH_PX),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct MarkStyle {
    pub(crate) color: Option<MarkColor>,
    pub(crate) backdrop: Option<Backdrop>,
    pub(crate) underline: Option<Line>,
    pub(crate) strikethrough: Option<Line>,
    pub(crate) margin_bar: Option<MarginBar>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum MarkBase {
    Default,
    Word,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct MarkStyles {
    pub(crate) base: Option<MarkBase>,
    pub(crate) insertion: MarkStyle,
    pub(crate) deletion: MarkStyle,
    pub(crate) move_from: MarkStyle,
    pub(crate) move_to: MarkStyle,
    pub(crate) format_change: MarkStyle,
}

impl MarkStyles {
    pub(crate) fn is_word(&self) -> bool {
        self.base == Some(MarkBase::Word)
    }

    pub(crate) fn margin_bar(&self) -> Option<BarPaint> {
        [
            &self.insertion,
            &self.deletion,
            &self.move_from,
            &self.move_to,
            &self.format_change,
        ]
        .into_iter()
        .find_map(|row| row.margin_bar.map(MarginBar::paint))
    }
}

const EMPTY_STYLE: MarkStyle = MarkStyle {
    color: None,
    backdrop: None,
    underline: None,
    strikethrough: None,
    margin_bar: None,
};

const fn rule(style: LineStyle, color: MarkColor, width: Option<f64>) -> Line {
    Line {
        style: Some(style),
        color: Some(color),
        width,
    }
}

const DEFAULT_INSERTION: MarkStyle = MarkStyle {
    backdrop: Some(Backdrop {
        color: MarkColor::Value("rgba(52, 168, 83, 0.08)"),
    }),
    underline: Some(rule(LineStyle::Dashed, MarkColor::Value("#2e7d32"), None)),
    ..EMPTY_STYLE
};

const DEFAULT_DELETION_COLOR: MarkColor = MarkColor::Value("#c62828");
const DEFAULT_DELETION: MarkStyle = MarkStyle {
    color: Some(DEFAULT_DELETION_COLOR),
    backdrop: Some(Backdrop {
        color: MarkColor::Value("rgba(211, 47, 47, 0.08)"),
    }),
    strikethrough: Some(rule(LineStyle::Solid, DEFAULT_DELETION_COLOR, None)),
    ..EMPTY_STYLE
};

pub(crate) static DEFAULT_MARK_STYLES: MarkStyles = MarkStyles {
    base: Some(MarkBase::Default),
    insertion: DEFAULT_INSERTION,
    deletion: DEFAULT_DELETION,
    move_from: DEFAULT_DELETION,
    move_to: DEFAULT_INSERTION,
    format_change: MarkStyle {
        underline: Some(rule(
            LineStyle::Dotted,
            MarkColor::Value("#6a1b9a"),
            Some(1.0),
        )),
        ..EMPTY_STYLE
    },
};

const WORD_MARGIN_STYLE: MarkStyle = MarkStyle {
    margin_bar: Some(MarginBar {
        color: Some(MarkColor::Value(CHANGE_BAR_COLOR)),
        width: Some(CHANGE_BAR_WIDTH_PX),
    }),
    ..EMPTY_STYLE
};

pub(crate) static WORD_MARK_STYLES: MarkStyles = MarkStyles {
    base: Some(MarkBase::Word),
    insertion: MarkStyle {
        color: Some(MarkColor::Author),
        underline: Some(rule(LineStyle::Solid, MarkColor::Author, None)),
        ..WORD_MARGIN_STYLE
    },
    deletion: MarkStyle {
        color: Some(MarkColor::Author),
        strikethrough: Some(rule(LineStyle::Solid, MarkColor::Author, None)),
        ..WORD_MARGIN_STYLE
    },
    move_from: MarkStyle {
        color: Some(MarkColor::Author),
        strikethrough: Some(rule(LineStyle::Double, MarkColor::Author, None)),
        ..WORD_MARGIN_STYLE
    },
    move_to: MarkStyle {
        color: Some(MarkColor::Author),
        underline: Some(rule(LineStyle::Double, MarkColor::Author, None)),
        ..WORD_MARGIN_STYLE
    },
    format_change: WORD_MARGIN_STYLE,
};

pub(crate) fn preset(base: MarkBase) -> &'static MarkStyles {
    match base {
        MarkBase::Default => &DEFAULT_MARK_STYLES,
        MarkBase::Word => &WORD_MARK_STYLES,
    }
}

