//! Content stream operators.

use crate::hayro::smallvec::{SmallVec, smallvec};
use crate::hayro::syntax::content::{INLINE_COLOR_COMPONENTS, Instruction, OperatorTrait, Stack};
use crate::hayro::syntax::object;
use crate::hayro::syntax::object::Array;
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::Number;
use crate::hayro::syntax::object::Object;
use crate::hayro::syntax::object::Stream;
use core::fmt::{Display, Formatter};

use crate::hayro::syntax::content::macros::{op_all, op_impl, op0, op1, op2, op3, op4, op6};

include!("ops_generated.rs");

fn parse_named_color<'b, 'a>(
    objects: &'b [Object<'a>],
) -> Option<(
    SmallVec<[Number; INLINE_COLOR_COMPONENTS]>,
    Option<&'b Name<'a>>,
)> {
    let mut nums = smallvec![];
    let mut name = None;

    for o in objects {
        match o {
            Object::Number(n) => nums.push(*n),
            Object::Name(n) => name = Some(n),
            _ => {
                return None;
            }
        }
    }

    Some((nums, name))
}

fn fmt_named_color(
    f: &mut Formatter<'_>,
    operator: &str,
    numbers: &[Number],
    name: Option<&Name<'_>>,
) -> core::fmt::Result {
    f.write_str(operator)?;
    if !numbers.is_empty() || name.is_some() {
        f.write_str("(")?;
        for (index, number) in numbers.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            Display::fmt(number, f)?;
        }
        if let Some(name) = name {
            if !numbers.is_empty() {
                f.write_str(" ")?;
            }
            Display::fmt(name, f)?;
        }
        f.write_str(")")?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub struct StrokeColorNamed<'b, 'a>(
    pub SmallVec<[Number; INLINE_COLOR_COMPONENTS]>,
    pub Option<&'b Name<'a>>,
);

impl Display for StrokeColorNamed<'_, '_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        fmt_named_color(f, "StrokeColorNamed", &self.0, self.1)
    }
}

op_impl!(
    StrokeColorNamed<'b, 'a>,
    "SCN",
    u8::MAX as usize,
    |stack: &'b Stack<'a>| {
        let (nums, name) = parse_named_color(stack.as_slice())?;
        Some(StrokeColorNamed(nums, name))
    }
);

#[derive(Debug, PartialEq, Clone)]
pub struct NonStrokeColorNamed<'b, 'a>(
    pub SmallVec<[Number; INLINE_COLOR_COMPONENTS]>,
    pub Option<&'b Name<'a>>,
);

impl Display for NonStrokeColorNamed<'_, '_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        fmt_named_color(f, "NonStrokeColorNamed", &self.0, self.1)
    }
}

op_impl!(
    NonStrokeColorNamed<'b, 'a>,
    "scn",
    u8::MAX as usize,
    |stack: &'b Stack<'a>| {
        let (nums, name) = parse_named_color(stack.as_slice())?;
        Some(NonStrokeColorNamed(nums, name))
    }
);

#[cfg(test)]
mod tests {
    use crate::hayro::syntax::content::TypedIter;
    use crate::hayro::syntax::content::ops::{
        BeginMarkedContentWithProperties, ClosePath, EndMarkedContent, FillPathNonZero, LineTo,
        MarkedContentPointWithProperties, MoveTo, NonStrokeColorDeviceRgb, NonStrokeColorNamed,
        SetGraphicsState, ShowText, StrokeColorNamed, Transform, TypedInstruction,
    };
    use crate::hayro::syntax::object::Name;
    use crate::hayro::syntax::object::Number;
    use crate::hayro::syntax::object::Object;
    use crate::hayro::syntax::object::dict::keys;
    use crate::hayro::syntax::object::{Dict, FromBytes};
    use alloc::vec::Vec;
    fn n(num: i32) -> Number {
        Number::from_i32(num)
    }

    #[test]
    fn basic_ops_1() {
        let input = b"
1 0 0 -1 0 200 cm
/g0 gs
1 0 0 rg
";

        let mut iter = TypedIter::new(input);

        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::Transform(Transform(a, b, c, d, e, f)))
                if [a, b, c, d, e, f] == [n(1), n(0), n(0), n(-1), n(0), n(200)]
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::SetGraphicsState(SetGraphicsState(name)))
                if name.as_ref() == b"g0"
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::NonStrokeColorDeviceRgb(NonStrokeColorDeviceRgb(r, g, b)))
                if [r, g, b] == [n(1), n(0), n(0)]
        ));
        assert!(iter.next().is_none());
    }

    #[test]
    fn basic_ops_2() {
        let input = b"
20 20 m
180 20 l
180 180 l
20 180 l
h
f
";

        let mut iter = TypedIter::new(input);

        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::MoveTo(MoveTo(x, y))) if [x, y] == [n(20), n(20)]
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::LineTo(LineTo(x, y))) if [x, y] == [n(180), n(20)]
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::LineTo(LineTo(x, y))) if [x, y] == [n(180), n(180)]
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::LineTo(LineTo(x, y))) if [x, y] == [n(20), n(180)]
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::ClosePath(ClosePath))
        ));
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::FillPathNonZero(FillPathNonZero))
        ));
        assert!(iter.next().is_none());
    }

    #[test]
    fn display_ops() {
        let mut iter = TypedIter::new(
            b"h 2 w 1 0 0 RG 0 0 10 20 re 10 20 m 30 20 60 40 90 80 c \
              0.1 0.2 SC 0.0 scn 1.0 /Spot SCN (Hello) Tj <00FF> Tj foo",
        );

        assert_eq!(format!("{}", iter.next().unwrap()), "ClosePath");
        assert_eq!(format!("{}", iter.next().unwrap()), "LineWidth(2)");
        assert_eq!(
            format!("{}", iter.next().unwrap()),
            "StrokeColorDeviceRgb(1 0 0)"
        );
        assert_eq!(format!("{}", iter.next().unwrap()), "RectPath(0 0 10 20)");
        assert_eq!(format!("{}", iter.next().unwrap()), "MoveTo(10 20)");
        assert_eq!(
            format!("{}", iter.next().unwrap()),
            "CubicTo(30 20 60 40 90 80)"
        );
        assert_eq!(format!("{}", iter.next().unwrap()), "StrokeColor(0.1 0.2)");
        assert_eq!(
            format!("{}", iter.next().unwrap()),
            "NonStrokeColorNamed(0.0)"
        );
        assert_eq!(
            format!("{}", iter.next().unwrap()),
            "StrokeColorNamed(1.0 /Spot)"
        );
        assert_eq!(format!("{}", iter.next().unwrap()), "ShowText(\"Hello\")");
        assert_eq!(format!("{}", iter.next().unwrap()), "ShowText([0, 255])");
        assert_eq!(format!("{}", iter.next().unwrap()), "Fallback(foo)");
        assert!(iter.next().is_none());
    }

    #[test]
    fn scn() {
        let input = b"
0.0 scn
1.0 1.0 1.0 /DeviceRgb SCN
";

        let mut iter = TypedIter::new(input);

        match iter.next() {
            Some(TypedInstruction::NonStrokeColorNamed(NonStrokeColorNamed(nums, None))) => {
                assert_eq!(nums.as_slice(), &[Number::from_f32(0.0)]);
            }
            other => panic!("unexpected instruction: {other:?}"),
        }

        match iter.next() {
            Some(TypedInstruction::StrokeColorNamed(StrokeColorNamed(nums, Some(name)))) => {
                assert_eq!(
                    nums.as_slice(),
                    &[
                        Number::from_f32(1.0),
                        Number::from_f32(1.0),
                        Number::from_f32(1.0)
                    ]
                );
                assert_eq!(name.as_ref(), b"DeviceRgb");
            }
            other => panic!("unexpected instruction: {other:?}"),
        }

        assert!(iter.next().is_none());
    }

    #[test]
    fn scn_device_n_pattern() {
        let input = [b"0.5 ".repeat(32), b"/P0 scn 0 0 m".to_vec()].concat();

        let mut iter = TypedIter::new(&input);

        match iter.next() {
            Some(TypedInstruction::NonStrokeColorNamed(NonStrokeColorNamed(nums, Some(name)))) => {
                assert_eq!(nums.as_slice(), &[Number::from_f32(0.5); 32]);
                assert_eq!(name.as_ref(), b"P0");
            }
            other => panic!("unexpected instruction: {other:?}"),
        }

        assert!(matches!(iter.next(), Some(TypedInstruction::MoveTo(_))));
        assert!(iter.next().is_none());
    }

    #[test]
    fn dp() {
        let input = b"/Attribute<</ShowCenterPoint false >> DP";

        let mut iter = TypedIter::new(input);

        match iter.next() {
            Some(TypedInstruction::MarkedContentPointWithProperties(
                MarkedContentPointWithProperties(name, object),
            )) => {
                assert_eq!(name.as_ref(), b"Attribute");
                assert_eq!(
                    object,
                    &Object::Dict(Dict::from_bytes(b"<</ShowCenterPoint false >>").unwrap())
                );
            }
            other => panic!("unexpected instruction: {other:?}"),
        }

        assert!(iter.next().is_none());
    }

    #[test]
    fn bdc_with_dict() {
        let input = b"/Span << /MCID 0 /Alt (Alt)>> BDC EMC";

        let mut iter = TypedIter::new(input);

        match iter.next() {
            Some(TypedInstruction::BeginMarkedContentWithProperties(
                BeginMarkedContentWithProperties(name, object),
            )) => {
                assert_eq!(name.as_ref(), b"Span");
                assert_eq!(
                    object,
                    &Object::Dict(Dict::from_bytes(b"<< /MCID 0 /Alt (Alt)>>").unwrap())
                );
            }
            other => panic!("unexpected instruction: {other:?}"),
        }

        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::EndMarkedContent(EndMarkedContent))
        ));
        assert!(iter.next().is_none());
    }

    #[test]
    fn bdc_with_name() {
        let input = b"/Span /Name BDC EMC";

        let mut iter = TypedIter::new(input);

        match iter.next() {
            Some(TypedInstruction::BeginMarkedContentWithProperties(
                BeginMarkedContentWithProperties(name, object),
            )) => {
                assert_eq!(name.as_ref(), b"Span");
                assert_eq!(object, &Object::Name(Name::new_unescaped(b"Name")));
            }
            other => panic!("unexpected instruction: {other:?}"),
        }

        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::EndMarkedContent(EndMarkedContent))
        ));
        assert!(iter.next().is_none());
    }

    #[test]
    fn stray_delimiters_between_instructions() {
        let mut iter = TypedIter::new(b"(First) Tj (Second) ] Tj ) } { > (Third) Tj");

        let mut texts = vec![];
        while let Some(instruction) = iter.next() {
            match instruction {
                TypedInstruction::ShowText(ShowText(text)) => texts.push(text.as_bytes().to_vec()),
                other => panic!("unexpected instruction: {other:?}"),
            }
        }

        assert_eq!(
            texts,
            [b"First".to_vec(), b"Second".to_vec(), b"Third".to_vec()]
        );
    }

    /// The strings shown by `content`, and whether its reading was cut.
    fn shown(content: &[u8]) -> (Vec<Vec<u8>>, bool) {
        let mut iter = TypedIter::new(content);
        let mut texts = vec![];
        while let Some(instruction) = iter.next() {
            if let TypedInstruction::ShowText(ShowText(text)) = instruction {
                texts.push(text.as_bytes().to_vec());
            }
        }
        (texts, iter.is_cut())
    }

    #[test]
    fn content_goes_on_after_what_does_not_read() {
        let many = |token: &str| token.repeat(34);
        for bad in [
            "m",
            "1 l",
            "h h 1 2 3 re",
            &format!("{}n", many("0 ")),
            &format!("{}n", many("/a ")),
            ">>",
            ">> n",
            "[ (a)",
            "<< /a",
            "BI",
            "BI 1 2",
        ] {
            let content = format!("{bad} BT (Text) Tj ET");
            let (texts, cut) = shown(content.as_bytes());
            assert_eq!(texts, [b"Text".to_vec()], "{bad}");
            assert!(!cut, "{bad}");
        }
    }

    #[test]
    fn content_with_much_that_does_not_read_is_cut_and_says_so() {
        let mut content = b"[ ".repeat(200_000);
        content.extend_from_slice(b"(Text) Tj");
        let start = std::time::Instant::now();
        assert_eq!(shown(&content), (vec![], true));
        assert!(start.elapsed().as_secs() < 20);
        assert_eq!(shown(b"(a) Tj BI /W 1 ID abc"), (vec![b"a".to_vec()], true));
        assert_eq!(shown(b"(a) Tj "), (vec![b"a".to_vec()], false));
    }

    #[test]
    fn an_operator_takes_the_last_of_too_many_operands() {
        let content = [b"9 ".repeat(40), b"1 2 m".to_vec()].concat();
        let mut iter = TypedIter::new(&content);
        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::MoveTo(MoveTo(x, y))) if [x, y] == [n(1), n(2)]
        ));
    }

    #[test]
    fn inline_image_without_ei() {
        let mut iter =
            TypedIter::new(b"0 0 1 rg BI /W 2 /H 2 /BPC 8 /CS /G /F /AHx ID 0066CCFF > 0 1 0 rg");

        assert!(matches!(
            iter.next(),
            Some(TypedInstruction::NonStrokeColorDeviceRgb(_))
        ));
        assert!(iter.next().is_none());
    }

    /// The data of the first inline image of `content`, and the instructions
    /// after it.
    fn inline_image(content: &[u8]) -> (Vec<u8>, usize) {
        let mut iter = TypedIter::new(content);
        let data = match iter.next() {
            Some(TypedInstruction::InlineImage(image)) => image.0.raw_data().to_vec(),
            other => panic!("{other:?}"),
        };
        let mut after = 0;
        while iter.next().is_some() {
            after += 1;
        }
        (data, after)
    }

    #[test]
    fn inline_image_ends_before_comments() {
        let (data, after) = inline_image(b"BI /W 2 /H 1 /CS /G /BPC 8 ID ab EI % c\n0 g 1 g");
        // The space before `EI` is part of the data.
        assert_eq!((data.as_slice(), after), (&b"ab "[..], 2));
        // An `EI` in a comment in the data is not the end.
        let (data, after) = inline_image(b"BI /W 2 /H 1 /CS /G /BPC 8 ID %EI\n EI % EI\n0 g");
        assert_eq!((data.as_slice(), after), (&b"%EI\n "[..], 1));
    }

    #[test]
    fn inline_image_goes_on_past_an_end_followed_by_a_string_of_bytes() {
        let mut data = b"ab EI\t(c".to_vec();
        data.extend([0xa6; 300]);
        data.extend(b" d ");
        let mut content = b"BI /W 2 /H 1 /CS /G /BPC 8 ID ".to_vec();
        content.extend(&data);
        content.extend(b"EI\nQ");
        assert_eq!(inline_image(&content), (data, 1));
    }

    #[test]
    fn inline_image_ends_where_the_look_ahead_is_cut_in_a_dictionary_end() {
        // The 256 bytes looked at after `EI` stop between the two of `>>`.
        let mut content = b"BI /W 2 /H 1 /CS /G /BPC 8 ID ab EI".to_vec();
        let after_ei = content.len();
        content.extend(b" /S <</MCID 1");
        content.resize(after_ei + 255, b' ');
        content.extend(b">> BDC BI /W 2 /H 1 /CS /G /BPC 8 ID cd EI");
        let (data, after) = inline_image(&content);
        assert_eq!((data.as_slice(), after), (&b"ab "[..], 2));
    }

    #[test]
    fn many_inline_images_followed_by_comments_end() {
        // No `EI` here is followed by what reads as content, so a search for
        // one that goes to the end for each image takes far longer.
        let one = b"BI /W 1 /H 1 /CS /G /BPC 8 ID a EI \x80\x81\n";
        let content = one.repeat(50_000);
        let start = std::time::Instant::now();
        let mut iter = TypedIter::new(&content);
        let mut images = 0;
        while let Some(op) = iter.next() {
            images += usize::from(matches!(op, TypedInstruction::InlineImage(_)));
        }
        assert_eq!(images, 50_000);
        assert!(start.elapsed().as_secs() < 10);
    }

    #[test]
    fn inline_image_keys_may_be_abbreviated() {
        let mut iter = TypedIter::new(b"BI /W 2 /H 1 /CS /G /BPC 8 ID ab EI");
        let Some(TypedInstruction::InlineImage(image)) = iter.next() else {
            panic!("no image");
        };
        let dict = image.0.dict();
        assert_eq!(dict.get::<u32>(keys::WIDTH), Some(2));
        assert_eq!(dict.get::<u32>(keys::BITS_PER_COMPONENT), Some(8));
    }
}
