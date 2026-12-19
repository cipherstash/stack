//! The trait of a value's shape, and the trait of each shape a sink takes.
//!
//! A method of a shape takes a sink of that shape only, so each test that
//! calls one names a sink that is not a sink of any shape. A value whose
//! shape is known only when the code runs goes into `checked()` of that
//! sink, which refuses a wrong shape.

use std::collections::BTreeMap;
use std::convert::Infallible;

use recipher_aead::frame::{FrameWriter, PASSTHROUGH};
use recipher_aead::plaintext::{
    Discard, EncryptMap, EncryptSeq, ScalarOrNull, Sink, TakesPassthrough, Tee,
};
use recipher_aead::{
    plan, to_frame, CipherText, DecodeError, Decrypt, Encrypt, EncryptError, EncryptNull, Frame,
    Node, Plaintext, Scalar, Unencryptable,
};
use vitaminc_protected::{AsProtectedRef, Buffer, Controlled, Protected};
use zeroize::Zeroize;

type Planned = Result<Node<Plaintext>, EncryptError<Infallible>>;

/// The bytes of the frame of `value`.
fn frame_of(value: impl Encrypt) -> Vec<u8> {
    to_frame(value)
        .expect("the value has a frame")
        .risky_ref()
        .to_vec()
}

#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct User {
    email: String,
    age: Option<u32>,
    #[aead(passthrough)]
    tenant: String,
}

#[derive(Encrypt, Decrypt, Debug, Clone, Copy, PartialEq)]
enum Role {
    Admin = 1,
    Member = 2,
}

/// A type that names itself.
#[derive(Encrypt)]
struct Tree {
    label: u32,
    children: Vec<Tree>,
}

fn ada() -> User {
    User {
        email: "ada@example.com".into(),
        age: Some(36),
        tenant: "acme".into(),
    }
}

mod given_a_scalar {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_scalar_only() {
        assert_eq!(
            42i64.visit_scalar(i64::sink()).ok(),
            Some(42),
            "the sink of an i64 should read the scalar back"
        );
    }

    #[test]
    fn it_walks_by_reference_into_the_same_sink() {
        let text = String::from("ada");

        assert_eq!(
            (&text).visit_scalar(String::sink()).ok(),
            Some(text),
            "a borrowed string should walk as the same scalar"
        );
    }

    #[test]
    fn it_walks_as_a_scalar_or_a_null() {
        assert_eq!(
            7u32.visit_scalar_or_null(Option::<u32>::sink()).ok(),
            Some(Some(7)),
            "a scalar should walk into a sink that takes a scalar or a null"
        );
    }

    #[test]
    fn it_walks_into_a_sink_of_any_shape_as_the_same_scalar() {
        assert_eq!(
            42i64.visit(i64::sink().checked()).ok(),
            42i64.visit_scalar(i64::sink()).ok(),
            "the walk of any shape should give what the walk of a scalar gives"
        );
    }
}

mod given_an_option_of_a_scalar {
    use super::*;

    #[test]
    fn a_value_walks_as_the_scalar() {
        assert_eq!(
            Some(7u32).visit_scalar_or_null(Option::<u32>::sink()).ok(),
            Some(Some(7)),
            "a `Some` should walk as the scalar inside it"
        );
    }

    #[test]
    fn no_value_walks_as_a_null() {
        assert_eq!(
            None::<u32>.visit_scalar_or_null(Option::<u32>::sink()).ok(),
            Some(None),
            "a `None` should walk as a null"
        );
    }

    #[test]
    fn no_value_walks_as_the_null_that_visit_gives() {
        let mut by_shape = Buffer::new();
        None::<i64>
            .visit_scalar_or_null(FrameWriter::new(&mut by_shape))
            .expect("the frame writer takes a null");

        assert_eq!(
            by_shape.risky_ref(),
            frame_of(None::<i64>).as_slice(),
            "a `None` should be the same null whichever walk writes it"
        );
    }
}

mod given_an_option_of_a_scalar_by_reference {
    use super::*;

    #[test]
    fn a_value_walks_as_the_scalar() {
        let text = Some(String::from("ada"));

        assert_eq!(
            (&text).visit_scalar_or_null(Option::<String>::sink()).ok(),
            Some(text),
            "a borrowed `Some` should walk as the scalar inside it"
        );
    }

    #[test]
    fn no_value_walks_as_a_null() {
        assert_eq!(
            (&None::<String>)
                .visit_scalar_or_null(Option::<String>::sink())
                .ok(),
            Some(None),
            "a borrowed `None` should walk as a null"
        );
    }

    #[test]
    fn no_value_walks_as_the_null_that_visit_gives() {
        let none = None::<i64>;
        let mut by_shape = Buffer::new();
        (&none)
            .visit_scalar_or_null(FrameWriter::new(&mut by_shape))
            .expect("the frame writer takes a null");

        assert_eq!(
            by_shape.risky_ref(),
            frame_of(none).as_slice(),
            "a borrowed `None` should be the same null whichever walk writes it"
        );
    }
}

mod given_a_protected_option_of_a_scalar {
    use super::*;

    #[test]
    fn a_value_walks_as_the_scalar() {
        let walked = Protected::new(Some(7u32)).visit_scalar_or_null(Option::<u32>::sink());

        assert_eq!(
            walked.ok(),
            Some(Some(7)),
            "a protected `Some` should walk as the scalar inside it"
        );
    }

    #[test]
    fn no_value_walks_as_the_null_that_visit_gives() {
        let mut by_shape = Buffer::new();
        Protected::new(None::<i64>)
            .visit_scalar_or_null(FrameWriter::new(&mut by_shape))
            .expect("the frame writer takes a null");

        assert_eq!(
            by_shape.risky_ref(),
            frame_of(None::<i64>).as_slice(),
            "a protected `None` should be the typed null of the `Option` inside"
        );
    }

    #[test]
    fn it_walks_by_reference_as_the_option_walks() {
        let protected = Protected::new(Some(String::from("ada")));

        let borrowed = (&protected).visit_scalar_or_null(Option::<String>::sink());
        let lent = protected
            .as_protected_ref()
            .visit_scalar_or_null(Option::<String>::sink());
        let lent_by_reference =
            (&protected.as_protected_ref()).visit_scalar_or_null(Option::<String>::sink());

        let ada = Some(Some(String::from("ada")));
        assert_eq!(
            (borrowed.ok(), lent.ok(), lent_by_reference.ok()),
            (ada.clone(), ada.clone(), ada),
            "each borrowed form of the protected `Option` should walk as the `Option`"
        );
    }
}

mod given_a_protected_struct {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_map_only() {
        assert_eq!(
            Protected::new(ada()).visit_map(User::sink()).ok(),
            Some(ada()),
            "a protected struct should walk as the map of the struct"
        );
    }

    #[test]
    fn it_walks_by_reference_as_the_struct_walks() {
        let protected = Protected::new(ada());

        let borrowed = (&protected).visit_map(User::sink());
        let lent = protected.as_protected_ref().visit_map(User::sink());
        let lent_by_reference = (&protected.as_protected_ref()).visit_map(User::sink());

        assert_eq!(
            (borrowed.ok(), lent.ok(), lent_by_reference.ok()),
            (Some(ada()), Some(ada()), Some(ada())),
            "each borrowed form of the protected struct should walk as the struct"
        );
    }

    #[test]
    fn it_writes_the_frame_that_the_walk_of_any_shape_writes() {
        let mut by_shape = Buffer::new();
        Protected::new(ada())
            .visit_map(FrameWriter::new(&mut by_shape))
            .expect("the frame writer takes a map");

        assert_eq!(
            by_shape.risky_ref(),
            frame_of(Protected::new(ada())).as_slice(),
            "the walk of a map should write the frame that the walk of any shape writes"
        );
    }
}

mod given_a_map {
    use super::*;

    #[test]
    fn a_derived_struct_walks_into_a_sink_that_takes_a_map_only() {
        assert_eq!(
            ada().visit_map(User::sink()).ok(),
            Some(ada()),
            "the sink of the struct should read the struct back"
        );
    }

    #[test]
    fn a_derived_struct_walks_by_reference_into_the_same_sink() {
        let user = ada();

        assert_eq!(
            (&user).visit_map(User::sink()).ok(),
            Some(ada()),
            "a borrowed struct should walk as the same map"
        );
    }

    #[test]
    fn a_map_of_strings_walks_into_a_sink_that_takes_a_map_only() {
        let scores = BTreeMap::from([(String::from("ada"), 7u32)]);

        assert_eq!(
            scores
                .clone()
                .visit_map(BTreeMap::<String, u32>::sink())
                .ok(),
            Some(scores),
            "the sink of the map should read the map back"
        );
    }

    #[test]
    fn it_walks_into_a_sink_of_any_shape_as_the_same_map() {
        let mut by_shape = Buffer::new();
        ada()
            .visit_map(FrameWriter::new(&mut by_shape))
            .expect("the frame writer takes a map");

        assert_eq!(
            by_shape.risky_ref(),
            frame_of(ada()).as_slice(),
            "the walk of a map should write the frame that the walk of any shape writes"
        );
    }

    #[test]
    fn a_type_that_names_itself_walks_as_a_map() {
        let tree = || Tree {
            label: 7,
            children: vec![Tree {
                label: 8,
                children: Vec::new(),
            }],
        };
        let mut by_shape = Buffer::new();
        tree()
            .visit_map(FrameWriter::new(&mut by_shape))
            .expect("the frame writer takes a map");

        assert_eq!(
            by_shape.risky_ref(),
            frame_of(tree()).as_slice(),
            "the walk of a map should write the frame that the walk of any shape writes"
        );
        assert!(
            Frame::parse(by_shape.risky_ref()).is_ok(),
            "the frame of a type that names itself should parse"
        );
    }
}

mod given_a_sequence {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_sequence_only() {
        let values = vec![Some(1u32), None, Some(3)];

        assert_eq!(
            values.clone().visit_seq(Vec::<Option<u32>>::sink()).ok(),
            Some(values),
            "the sink of the sequence should read the sequence back"
        );
    }

    #[test]
    fn it_walks_by_reference_into_the_same_sink() {
        let values = vec![String::from("a"), String::from("b")];

        assert_eq!(
            (&values).visit_seq(Vec::<String>::sink()).ok(),
            Some(values),
            "a borrowed sequence should walk as the same sequence"
        );
    }
}

mod given_a_protected_sequence {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_sequence_only() {
        let walked = Protected::new(vec![1u32, 2]).visit_seq(Vec::<u32>::sink());

        assert_eq!(
            walked.ok(),
            Some(vec![1, 2]),
            "a protected `Vec` should walk as the sequence inside it"
        );
    }

    #[test]
    fn it_walks_by_reference_as_the_sequence_walks() {
        let protected = Protected::new(vec![String::from("a"), String::from("b")]);

        let borrowed = (&protected).visit_seq(Vec::<String>::sink());
        let lent = protected
            .as_protected_ref()
            .visit_seq(Vec::<String>::sink());
        let lent_by_reference = (&protected.as_protected_ref()).visit_seq(Vec::<String>::sink());

        let values = Some(vec![String::from("a"), String::from("b")]);
        assert_eq!(
            (borrowed.ok(), lent.ok(), lent_by_reference.ok()),
            (values.clone(), values.clone(), values),
            "each borrowed form of the protected `Vec` should walk as the `Vec`"
        );
    }
}

mod given_a_derived_fieldless_enum {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_scalar_only() {
        assert_eq!(
            Role::Member.visit_scalar(Role::sink()).ok(),
            Some(Role::Member),
            "the sink of the enum should read the variant back"
        );
    }

    #[test]
    fn it_walks_by_reference_into_the_same_sink() {
        assert_eq!(
            (&Role::Admin).visit_scalar(Role::sink()).ok(),
            Some(Role::Admin),
            "a borrowed variant should walk as the same scalar"
        );
    }

    #[test]
    fn an_option_of_it_is_a_scalar_or_a_null() {
        assert_eq!(
            None::<Role>
                .visit_scalar_or_null(Option::<Role>::sink())
                .ok(),
            Some(None),
            "a `None` of the enum should walk as a null"
        );
    }
}

mod given_a_value_of_any_shape {
    use super::*;

    fn refusal<T>(walked: Result<T, DecodeError>) -> Option<String> {
        walked.err().map(|refused| refused.to_string())
    }

    #[test]
    fn a_checked_scalar_sink_refuses_a_sequence_with_its_own_reason() {
        let refused = vec![1i32, 2].visit(i64::sink().checked());

        assert_eq!(
            refusal(refused).as_deref(),
            Some("expected i64"),
            "the sink of a scalar should refuse a sequence with its own reason"
        );
    }

    #[test]
    fn a_checked_sequence_sink_refuses_a_scalar_with_its_own_reason() {
        let refused = 7i32.visit(Vec::<i64>::sink().checked());

        assert_eq!(
            refusal(refused).as_deref(),
            Some("expected sequence"),
            "the sink of a sequence should refuse a scalar with its own reason"
        );
    }

    #[test]
    fn a_checked_struct_sink_refuses_a_scalar_by_the_name_of_the_struct() {
        let refused = 7i32.visit(User::sink().checked());

        assert_eq!(
            refusal(refused).as_deref(),
            Some("expected User"),
            "the sink of a struct should refuse a scalar by the name of the struct"
        );
    }

    #[test]
    fn the_sink_of_an_element_refuses_a_wrong_shape_when_the_code_runs() {
        let refused = vec![vec![1i32]].visit_seq(Vec::<i64>::sink());

        assert_eq!(
            refusal(refused).as_deref(),
            Some("expected i64"),
            "the sink of an element should refuse a sequence where it takes a scalar"
        );
    }
}

mod given_a_checked_sink_that_takes_a_scalar_only {
    use super::*;
    use recipher_aead::plaintext::{Checked, ScalarOnly, TakesNull, TakesScalar};
    use recipher_aead::{FixedType, Logical, Physical, Width};

    /// A sink that takes one scalar, and returns whether that scalar was
    /// `Physical::Null`.
    struct ReadsANull;

    impl Sink for ReadsANull {
        type Ok = bool;
        type Error = DecodeError;
        type Checked = Checked<Self, ScalarOnly>;

        fn checked(self) -> Self::Checked {
            Checked::<_, ScalarOnly>::new(self)
        }
    }

    impl TakesScalar for ReadsANull {
        fn scalar(self, _: Option<Logical>, value: Physical<'_>) -> Result<bool, DecodeError> {
            Ok(matches!(value, Physical::Null))
        }
    }

    #[test]
    fn an_untyped_null_reaches_the_sink_as_the_scalar_null() {
        assert_eq!(
            ReadsANull.checked().null().ok(),
            Some(true),
            "the checked sink should give the sink `Physical::Null` as a scalar"
        );
    }

    #[test]
    fn a_typed_null_is_refused() {
        let ty = FixedType::plain(Width::I64).expect("an i64 has a fixed width");

        let refused = ReadsANull.checked().typed_null(ty);

        assert_eq!(
            refused.err().map(|refused| refused.to_string()).as_deref(),
            Some("expected scalar"),
            "the checked sink should refuse a typed null, and not give it to the sink"
        );
    }
}

mod given_a_passthrough {
    use super::*;

    /// The frame of `[1, 2]`, with a passthrough tag before it.
    fn passthrough_frame() -> Vec<u8> {
        let mut bytes = vec![PASSTHROUGH];
        bytes.extend(frame_of(vec![1u16, 2]));
        bytes
    }

    #[test]
    fn the_encrypting_sink_keeps_it_as_one_passthrough_node() {
        let bytes = passthrough_frame();
        let frame = Frame::parse(&bytes).expect("the frame is valid");

        let planned: Planned = plan(frame);

        let kept = match planned.expect("the frame is planned") {
            CipherText::Passthrough(kept) => Some(kept.0),
            _ => None,
        };
        assert_eq!(
            kept,
            Some(frame_of(vec![1u16, 2])),
            "the node should hold the frame of the subtree, with no tag"
        );
    }

    #[test]
    fn the_frame_writer_writes_it_after_its_tag() {
        let bytes = passthrough_frame();
        let frame = Frame::parse(&bytes).expect("the frame is valid");

        assert_eq!(
            frame_of(frame),
            bytes,
            "the frame writer should write the passthrough tag, then the subtree"
        );
    }

    #[test]
    fn a_value_that_has_no_frame_is_refused_as_an_unframable_passthrough() {
        use recipher_aead::plaintext::Raw;
        use recipher_aead::{Logical, Physical};

        // Text is not a date, so the frame writer refuses the scalar.
        let not_a_date = Raw(Some(Logical::Date), Physical::Text("x"));
        let sink = recipher_aead::EncryptSink::<Infallible>::new()
            .passthrough()
            .expect("the root takes a passthrough");

        let refused = not_a_date.visit(sink);

        let reason = match refused {
            Err(EncryptError::Shape(refusal)) => Some(refusal.reason()),
            _ => None,
        };
        assert_eq!(
            reason,
            Some(Unencryptable::UnframablePassthrough),
            "a subtree that has no frame should be refused as unframable"
        );
    }

    #[test]
    fn a_discarding_sink_takes_it_and_keeps_nothing() {
        let walked = Discard::<DecodeError>::new()
            .passthrough()
            .and_then(|sink| vec![1u16, 2].visit(sink));

        assert!(walked.is_ok(), "a discarding sink should take a subtree");
    }
}

mod given_two_sinks_that_share_a_walk {
    use super::*;

    #[test]
    fn both_frame_writers_see_a_struct_with_a_passthrough_field() {
        let (mut left, mut right) = (Buffer::new(), Buffer::new());

        ada()
            .visit(Tee(
                FrameWriter::new(&mut left),
                FrameWriter::new(&mut right),
            ))
            .expect("both sides take the struct");

        assert_eq!(
            left.risky_ref(),
            right.risky_ref(),
            "both sides of a tee should write the same frame"
        );
        assert_eq!(
            left.risky_ref(),
            frame_of(ada()).as_slice(),
            "a tee should write the frame that one frame writer writes"
        );
    }
}

mod given_a_type_of_another_crate {
    use recipher_aead::plaintext::{depth, AnySink, SealedNull, TakesScalar};

    use super::*;

    /// A temperature in degrees Celsius: one scalar.
    struct Celsius(i32);

    impl Scalar for Celsius {
        fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.0.visit_scalar(sink)
        }
    }

    impl Encrypt for Celsius {
        const DEPTH: Option<usize> = depth::SCALAR;

        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            self.visit_scalar(sink)
        }
    }

    impl EncryptNull for Celsius {
        const SEALED_NULL: Option<SealedNull> = <i32 as EncryptNull>::SEALED_NULL;
    }

    #[test]
    fn a_scalar_is_a_scalar_or_a_null() {
        assert_eq!(
            Celsius(21).visit_scalar_or_null(Option::<i32>::sink()).ok(),
            Some(Some(21)),
            "a scalar of another crate should be a scalar or a null"
        );
    }

    #[test]
    fn an_option_of_a_scalar_is_a_scalar_or_a_null() {
        assert_eq!(
            None::<Celsius>
                .visit_scalar_or_null(Option::<i32>::sink())
                .ok(),
            Some(None),
            "an absent scalar of another crate should walk as the null of its type"
        );
    }

    /// The null of a `None` is typed: an `Option<String>` refuses it. An
    /// `Option<i32>` takes a typed `i32` null and an untyped null alike. So
    /// only another sink shows that the null has the type of `Celsius`.
    #[test]
    fn an_option_of_a_scalar_walks_as_the_typed_null_of_its_type() {
        let refused = None::<Celsius>.visit_scalar_or_null(Option::<String>::sink());

        assert!(
            refused.is_err(),
            "an absent `Celsius` should walk as a typed `i32` null, which an \
             `Option<String>` refuses, got {refused:?}"
        );
    }

    // `trybuild` starts rustc and reads the filesystem. Neither can run
    // inside Miri.
    #[cfg(not(miri))]
    #[test]
    fn an_impl_of_scalar_or_null_does_not_compile() {
        let tests = trybuild::TestCases::new();
        tests.compile_fail("tests/ui/scalar_or_null/*.rs");
    }
}
