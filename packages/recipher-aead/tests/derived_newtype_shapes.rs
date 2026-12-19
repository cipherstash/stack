//! A newtype that derives `Encrypt` has the shape of its inner type.
//!
//! The derive writes an impl of `Transparent` for every newtype, for the
//! type and for a borrow of it. The blanket impls over `Transparent` give
//! the newtype the shape of its inner type:
//!
//! - A newtype over a scalar is a `Scalar`.
//! - A newtype over a `Vec` is an `EncryptSeq`.
//! - A newtype over a struct is an `EncryptMap`.
//!
//! The compile-fail tests under `tests/ui/scalar` show an impl that does
//! not apply.
//!
//! Each walk of one shape writes the frame that `visit` writes, so no stored
//! byte depends on which walk wrote it.

use recipher_aead::frame::FrameWriter;
use recipher_aead::plaintext::{EncryptMap, EncryptSeq, ScalarOrNull};
use recipher_aead::{to_frame, Decrypt, Encrypt, Scalar};
use vitaminc_protected::{AsProtectedRef, Buffer, Controlled, Protected};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The bytes of the frame of `value`.
fn frame_of(value: impl Encrypt) -> Vec<u8> {
    to_frame(value)
        .expect("the value has a frame")
        .risky_ref()
        .to_vec()
}

/// An email address: a newtype over a scalar.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Email(String);

/// A list of tags: a newtype over a sequence.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Tags(Vec<String>);

/// A user: a struct, so a map.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct User {
    email: String,
    age: u32,
}

/// A profile: a newtype over a struct.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Profile(User);

/// A work address: a newtype over a newtype over a scalar.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Work(Email);

/// A newtype with a type parameter.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Wrapper<T>(T);

/// A newtype with a type parameter named as the type parameter of a
/// method that the derive writes.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Shadow<__R>(__R);

/// A type alias named as the type parameter of `__with_inner`.
type __R = String;

/// A type alias named as the type parameter of `visit`.
type __S = String;

/// A newtype over the alias `__R`.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Aliased(__R);

/// A newtype over the alias `__S`.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct AliasedSink(__S);

/// A struct with the names of two parameters that the derive writes: the
/// lifetime of a borrow, and the sink of each walk.
#[derive(Encrypt, Debug, Clone, PartialEq)]
struct Borrowed<'__r, __S> {
    name: &'__r str,
    count: __S,
}

/// A struct with a lifetime named as the lifetime of the entry sink that
/// `Decrypt` writes.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize)]
struct Row<'__s> {
    name: String,
    #[aead(skip)]
    #[zeroize(skip)]
    origin: core::marker::PhantomData<&'__s ()>,
}

/// A newtype over a borrowed scalar.
#[derive(Encrypt, Debug, Clone, Copy)]
struct Name<'a>(&'a str);

/// A newtype over a borrowed scalar, with a lifetime whose name starts
/// with two underscores, as the names that the derive writes do.
#[derive(Encrypt, Debug, Clone, Copy)]
struct Label<'__a>(&'__a str);

/// A newtype that implements `Drop`, so its field is taken.
#[derive(Encrypt, Decrypt, Debug, PartialEq, Zeroize, ZeroizeOnDrop)]
struct Token(#[aead(take)] String);

/// A newtype that names itself: a sequence of forests.
#[derive(Encrypt, Debug, Clone)]
struct Forest(Vec<Forest>);

/// A newtype that names itself as `Self`.
#[derive(Encrypt, Debug, Clone)]
struct Nested(Vec<Self>);

/// Two newtypes that name each other.
#[derive(Encrypt, Debug, Clone)]
#[aead(recursive)]
struct Even(Vec<Odd>);

/// Two newtypes that name each other.
#[derive(Encrypt, Debug, Clone)]
#[aead(recursive)]
struct Odd(Vec<Even>);

fn ada() -> Email {
    Email("ada@example.com".into())
}

fn tags() -> Tags {
    Tags(vec!["admin".into(), "staff".into()])
}

fn profile() -> Profile {
    Profile(User {
        email: "ada@example.com".into(),
        age: 36,
    })
}

/// The frame that `walk` writes into a frame writer.
fn walked<O, E>(walk: impl FnOnce(FrameWriter<'_>) -> Result<O, E>) -> Vec<u8>
where
    E: core::fmt::Debug,
{
    let mut buffer = Buffer::new();
    walk(FrameWriter::new(&mut buffer)).expect("the frame writer takes the value");
    buffer.risky_ref().to_vec()
}

mod given_a_newtype_over_a_scalar {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_scalar_only() {
        assert_eq!(
            ada().visit_scalar(Email::sink()).ok(),
            Some(ada()),
            "the sink of the newtype should read the scalar back"
        );
    }

    #[test]
    fn it_walks_by_reference_into_the_same_sink() {
        let email = ada();

        assert_eq!(
            (&email).visit_scalar(Email::sink()).ok(),
            Some(ada()),
            "a borrowed newtype should walk as the same scalar"
        );
    }

    #[test]
    fn it_writes_the_frame_that_visit_writes() {
        assert_eq!(
            walked(|sink| ada().visit_scalar(sink)),
            frame_of(ada()),
            "the walk of a scalar should write the frame that the walk of any shape writes"
        );
        let email = ada();
        let by_visit = frame_of(&email);
        assert_eq!(
            walked(|sink| (&email).visit_scalar(sink)),
            by_visit,
            "the walk of a borrowed scalar should write the frame of the borrow"
        );
    }

    #[test]
    fn it_writes_the_frame_of_its_inner_value() {
        assert_eq!(
            frame_of(ada()),
            frame_of(String::from("ada@example.com")),
            "a newtype should add nothing to the frame of its inner value"
        );
    }

    #[test]
    fn it_and_an_option_of_it_are_a_scalar_or_a_null() {
        assert_eq!(
            ada().visit_scalar_or_null(Option::<Email>::sink()).ok(),
            Some(Some(ada())),
            "the newtype should walk as a scalar or a null"
        );
        assert_eq!(
            None::<Email>
                .visit_scalar_or_null(Option::<Email>::sink())
                .ok(),
            Some(None),
            "a `None` of the newtype should walk as a null"
        );
        assert_eq!(
            (&Some(ada()))
                .visit_scalar_or_null(Option::<Email>::sink())
                .ok(),
            Some(Some(ada())),
            "a borrowed `Some` of the newtype should walk as the scalar"
        );
    }

    #[test]
    fn a_newtype_over_it_is_a_scalar_too() {
        let work = Work(ada());

        assert_eq!(
            work.clone().visit_scalar(Work::sink()).ok(),
            Some(work.clone()),
            "a newtype over a newtype over a scalar should walk as the scalar"
        );
        assert_eq!(
            (&work).visit_scalar(Work::sink()).ok(),
            Some(work),
            "a borrowed newtype over a newtype should walk as the scalar"
        );
    }

    #[test]
    fn a_protected_newtype_walks_as_the_scalar() {
        let protected = Protected::new(ada());

        let lent = protected.as_protected_ref().visit_scalar(Email::sink());
        let borrowed = (&protected).visit_scalar(Email::sink());
        let owned = protected.visit_scalar(Email::sink());

        assert_eq!(
            (owned.ok(), borrowed.ok(), lent.ok()),
            (Some(ada()), Some(ada()), Some(ada())),
            "each form of a protected newtype should walk as the scalar inside it"
        );
    }

    #[test]
    fn a_newtype_over_a_borrowed_scalar_is_a_scalar() {
        let name = Name("ada");

        assert_eq!(
            walked(|sink| name.visit_scalar(sink)),
            frame_of("ada"),
            "a newtype over a `&str` should walk as the `&str`"
        );
        assert_eq!(
            walked(|sink| (&name).visit_scalar(sink)),
            frame_of("ada"),
            "a borrowed newtype over a `&str` should walk as the `&str`"
        );
    }

    #[test]
    fn a_taken_field_walks_as_the_scalar() {
        let token = Token("example-only".into());

        assert_eq!(
            walked(|sink| Token("example-only".into()).visit_scalar(sink)),
            frame_of(Token("example-only".into())),
            "a taken field should walk as the frame that `visit` writes"
        );
        assert_eq!(
            (&token).visit_scalar(Token::sink()).ok(),
            Some(Token("example-only".into())),
            "a borrowed newtype with a taken field should walk as the scalar"
        );
    }
}

mod given_a_newtype_over_a_sequence {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_sequence_only() {
        assert_eq!(
            tags().visit_seq(Tags::sink()).ok(),
            Some(tags()),
            "the sink of the newtype should read the sequence back"
        );
    }

    #[test]
    fn it_walks_by_reference_into_the_same_sink() {
        let tags = tags();

        assert_eq!(
            (&tags).visit_seq(Tags::sink()).ok(),
            Some(tags.clone()),
            "a borrowed newtype should walk as the same sequence"
        );
    }

    #[test]
    fn it_writes_the_frame_that_visit_writes() {
        assert_eq!(
            walked(|sink| tags().visit_seq(sink)),
            frame_of(tags()),
            "the walk of a sequence should write the frame that the walk of any shape writes"
        );
        assert_eq!(
            frame_of(tags()),
            frame_of(vec![String::from("admin"), String::from("staff")]),
            "a newtype should add nothing to the frame of its inner value"
        );
    }

    #[test]
    fn a_protected_newtype_walks_as_the_sequence() {
        let protected = Protected::new(tags());

        let lent = protected.as_protected_ref().visit_seq(Tags::sink());
        let borrowed = (&protected).visit_seq(Tags::sink());
        let owned = protected.visit_seq(Tags::sink());

        assert_eq!(
            (owned.ok(), borrowed.ok(), lent.ok()),
            (Some(tags()), Some(tags()), Some(tags())),
            "each form of a protected newtype should walk as the sequence inside it"
        );
    }
}

mod given_a_newtype_over_a_struct {
    use super::*;

    #[test]
    fn it_walks_into_a_sink_that_takes_a_map_only() {
        assert_eq!(
            profile().visit_map(Profile::sink()).ok(),
            Some(profile()),
            "the sink of the newtype should read the map back"
        );
    }

    #[test]
    fn it_walks_by_reference_into_the_same_sink() {
        let profile = profile();

        assert_eq!(
            (&profile).visit_map(Profile::sink()).ok(),
            Some(profile.clone()),
            "a borrowed newtype should walk as the same map"
        );
    }

    #[test]
    fn it_writes_the_frame_that_visit_writes() {
        assert_eq!(
            walked(|sink| profile().visit_map(sink)),
            frame_of(profile()),
            "the walk of a map should write the frame that the walk of any shape writes"
        );
    }
}

mod given_a_newtype_with_a_type_parameter {
    use super::*;

    #[test]
    fn it_has_the_shape_of_the_type_it_is_given() {
        assert_eq!(
            Wrapper(7u32).visit_scalar(Wrapper::<u32>::sink()).ok(),
            Some(Wrapper(7)),
            "a newtype of a `u32` should walk as a scalar"
        );
        assert_eq!(
            Wrapper(vec![1u32, 2])
                .visit_seq(Wrapper::<Vec<u32>>::sink())
                .ok(),
            Some(Wrapper(vec![1, 2])),
            "a newtype of a `Vec<u32>` should walk as a sequence"
        );
        assert_eq!(
            Wrapper(ada()).visit_scalar(Wrapper::<Email>::sink()).ok(),
            Some(Wrapper(ada())),
            "a newtype of a derived newtype should walk as its scalar"
        );
    }

    #[test]
    fn it_walks_with_a_parameter_named_as_one_of_the_derive() {
        let shadow = Shadow(String::from("ada"));

        assert_eq!(
            shadow.clone().visit_scalar(Shadow::<String>::sink()).ok(),
            Some(shadow.clone()),
            "a newtype with a parameter named `__R` should walk as a scalar"
        );
        assert_eq!(
            (&shadow).visit_scalar(Shadow::<String>::sink()).ok(),
            Some(shadow.clone()),
            "a borrowed newtype with a parameter named `__R` should walk as a scalar"
        );
    }

    #[test]
    fn it_walks_by_reference_as_the_type_it_is_given() {
        let wrapped = Wrapper(String::from("ada"));

        assert_eq!(
            (&wrapped).visit_scalar(Wrapper::<String>::sink()).ok(),
            Some(wrapped.clone()),
            "a borrowed newtype of a `String` should walk as a scalar"
        );
    }
}

mod given_names_that_the_derive_writes {
    use super::*;

    #[test]
    fn a_newtype_over_a_type_alias_of_one_of_those_names_walks_as_its_scalar() {
        let aliased = Aliased(String::from("ada"));
        let sink = AliasedSink(String::from("ada"));

        assert_eq!(
            aliased.clone().visit_scalar(Aliased::sink()).ok(),
            Some(aliased.clone()),
            "a newtype over the alias `__R` should walk as a scalar"
        );
        assert_eq!(
            (&aliased).visit_scalar(Aliased::sink()).ok(),
            Some(aliased),
            "a borrowed newtype over the alias `__R` should walk as a scalar"
        );
        assert_eq!(
            sink.clone().visit_scalar(AliasedSink::sink()).ok(),
            Some(sink),
            "a newtype over the alias `__S` should walk as a scalar"
        );
    }

    #[test]
    fn a_struct_with_a_lifetime_and_a_parameter_of_those_names_walks() {
        let borrowed = Borrowed {
            name: "ada",
            count: 7u32,
        };

        assert_eq!(
            walked(|sink| borrowed.clone().visit_map(sink)),
            frame_of(borrowed.clone()),
            "a struct named with `'__r` and `__S` should walk as `visit` walks it"
        );
        assert_eq!(
            walked(|sink| (&borrowed).visit_map(sink)),
            frame_of(&borrowed),
            "a borrow of the struct should walk as `visit` walks it"
        );
    }

    #[test]
    fn a_struct_with_a_lifetime_of_that_name_opens_as_itself() {
        let row = || Row {
            name: String::from("ada"),
            origin: core::marker::PhantomData,
        };

        assert_eq!(
            row().visit_map(Row::sink()).ok(),
            Some(row()),
            "a struct with the lifetime `'__s` should walk into its own sink"
        );
    }
}

mod given_a_newtype_that_names_itself {
    use super::*;

    #[test]
    fn it_walks_as_a_sequence() {
        let forest = || Forest(vec![Forest(Vec::new()), Forest(Vec::new())]);

        assert_eq!(
            walked(|sink| forest().visit_seq(sink)),
            frame_of(forest()),
            "a newtype over a `Vec` of itself should walk as a sequence"
        );
        assert_eq!(
            walked(|sink| (&forest()).visit_seq(sink)),
            frame_of(forest()),
            "a borrowed newtype over a `Vec` of itself should walk as a sequence"
        );
    }

    #[test]
    fn it_walks_as_a_sequence_when_it_names_itself_as_self() {
        let nested = || Nested(vec![Nested(Vec::new())]);

        assert_eq!(
            walked(|sink| nested().visit_seq(sink)),
            frame_of(nested()),
            "a newtype over a `Vec<Self>` should walk as a sequence"
        );
        assert_eq!(
            walked(|sink| (&nested()).visit_seq(sink)),
            frame_of(nested()),
            "a borrowed newtype over a `Vec<Self>` should walk as a sequence"
        );
    }

    #[test]
    fn two_newtypes_that_name_each_other_walk_as_sequences() {
        let even = || Even(vec![Odd(vec![Even(Vec::new())])]);

        assert_eq!(
            walked(|sink| even().visit_seq(sink)),
            frame_of(even()),
            "a recursive newtype should walk as a sequence"
        );
        assert_eq!(
            walked(|sink| (&even()).visit_seq(sink)),
            frame_of(even()),
            "a borrowed recursive newtype should walk as a sequence"
        );
    }
}

/// A bound of each shape, so that the compiler checks the impls by name.
mod given_a_bound_of_each_shape {
    use super::*;

    fn is_a_scalar<T: Scalar>() {}
    fn is_a_scalar_or_a_null<T: ScalarOrNull>() {}
    fn is_a_sequence<T: EncryptSeq>() {}
    fn is_a_map<T: EncryptMap>() {}

    #[test]
    fn each_newtype_meets_the_bound_of_its_inner_shape() {
        is_a_scalar::<Email>();
        is_a_scalar::<&Email>();
        is_a_scalar::<Work>();
        is_a_scalar::<Wrapper<i64>>();
        is_a_scalar::<&Wrapper<i64>>();
        is_a_scalar::<Protected<Email>>();
        is_a_scalar::<Name<'static>>();
        is_a_scalar::<Label<'static>>();
        is_a_scalar::<&Label<'static>>();
        is_a_scalar::<Token>();
        is_a_scalar_or_a_null::<Email>();
        is_a_scalar_or_a_null::<Option<Email>>();
        is_a_scalar_or_a_null::<&Option<Email>>();
        is_a_sequence::<Tags>();
        is_a_sequence::<&Tags>();
        is_a_sequence::<Wrapper<Vec<Email>>>();
        is_a_sequence::<Protected<Tags>>();
        is_a_sequence::<Forest>();
        is_a_sequence::<&Nested>();
        is_a_sequence::<Even>();
        is_a_map::<Profile>();
        is_a_map::<&Profile>();
        is_a_map::<Protected<Profile>>();
    }
}
