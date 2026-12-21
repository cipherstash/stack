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

/// A newtype with a raw type parameter named as the type parameter of
/// `__with_inner`.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct RawShadow<r#__R>(r#__R);

/// Types whose const parameters, or a constant that a field type names,
/// use the names that the derives bind. A const parameter is in scope in
/// each function of the impls, so it would take the place of a binding of
/// the same name. The names are in lower case, as the bindings are, so the
/// module allows them.
/// The crate under the name of the type parameter of `visit`, `__S`.
mod crate_named_as_a_parameter {
    pub(super) use recipher_aead as __S;

    /// A newtype whose derives name the crate as `__S`.
    #[derive(super::Encrypt, super::Decrypt, Debug, Clone, PartialEq)]
    #[aead(crate = "__S")]
    pub(super) struct Pin(pub(super) u32);
}

mod const_names {
    #![allow(non_upper_case_globals)]

    use super::*;

    /// A struct whose lifetimes, const parameters, and field types use each
    /// name that the derives write for a struct.
    #[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
    pub(super) struct Everything<
        '__r,
        '__s,
        const __sink: usize,
        const __map: usize,
        const __entry: usize,
        const __passthrough: usize,
        const __err: usize,
        const __key: usize,
        const __value: usize,
    > {
        pub(super) name: __S,
        pub(super) other: __R,
        pub(super) body: [u8; __sink],
        #[aead(passthrough)]
        pub(super) kind: __S,
        #[aead(skip)]
        #[zeroize(skip)]
        pub(super) origin: core::marker::PhantomData<(&'__r (), &'__s ())>,
    }

    /// A newtype whose const parameters use each name that the derives write
    /// for a newtype.
    #[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
    pub(super) struct Chunk<
        const __walk: usize,
        const __sink: usize,
        const __value: usize,
        const __ty: usize,
        const __key: usize,
    >(pub(super) [u8; __walk]);

    /// A fieldless enum whose const parameters use each name that the derives
    /// write for an enum.
    #[derive(Encrypt, Decrypt, Debug, Clone, Copy, PartialEq)]
    pub(super) enum Level<
        const __sink: usize,
        const __ty: usize,
        const __value: usize,
        const __int: usize,
    > {
        Low,
        High,
    }

    /// A constant that a field type names, with the name of a binding that the
    /// derive writes for a struct. It is in a module of its own. So it is not
    /// in scope at the other derives of this file.
    pub(super) mod named_constant {
        use recipher_aead::{Decrypt, Encrypt};

        const __err: usize = 3;

        /// A struct whose field type names the constant `__err`.
        #[derive(Encrypt, Decrypt, Debug, Clone, PartialEq)]
        pub(crate) struct Block {
            pub(crate) body: [u8; __err],
        }
    }
}

use const_names::{named_constant, Chunk, Everything, Level};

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

/// A macro that reads `Self` as a token of its own, not as a type.
macro_rules! text {
    (Self) => {
        String
    };
}

/// A newtype whose field type passes `Self` to a macro.
#[derive(Encrypt, Decrypt, Debug, Clone, PartialEq, Zeroize)]
struct Handle(text!(Self));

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
    fn a_newtype_whose_crate_path_has_one_of_those_names_walks_and_opens() {
        use crate_named_as_a_parameter::Pin;

        let pin = Pin(1234);

        assert_eq!(
            pin.clone().visit_scalar(Pin::sink()).ok(),
            Some(pin.clone()),
            "a newtype that names the crate as `__S` should walk as a scalar and open"
        );
        assert_eq!(
            (&pin).visit_scalar(Pin::sink()).ok(),
            Some(pin),
            "a borrowed newtype that names the crate as `__S` should walk as a scalar"
        );
    }

    #[test]
    fn a_newtype_with_a_raw_parameter_of_that_name_walks_as_its_scalar() {
        let raw = RawShadow(String::from("ada"));

        assert_eq!(
            raw.clone().visit_scalar(RawShadow::<String>::sink()).ok(),
            Some(raw.clone()),
            "a newtype with the parameter `r#__R` should walk as a scalar"
        );
        assert_eq!(
            (&raw).visit_scalar(RawShadow::<String>::sink()).ok(),
            Some(raw),
            "a borrowed newtype with the parameter `r#__R` should walk as a scalar"
        );
    }

    fn everything() -> Everything<'static, 'static, 2, 0, 0, 0, 0, 0, 0> {
        Everything {
            name: String::from("ada"),
            other: String::from("lovelace"),
            body: [1, 2],
            kind: String::from("person"),
            origin: core::marker::PhantomData,
        }
    }

    #[test]
    fn a_struct_with_const_parameters_of_those_names_walks_and_opens() {
        assert_eq!(
            walked(|sink| everything().visit_map(sink)),
            frame_of(everything()),
            "the struct should walk as `visit` walks it"
        );
        assert_eq!(
            walked(|sink| (&everything()).visit_map(sink)),
            frame_of(everything()),
            "a borrow of the struct should walk as `visit` walks it"
        );
        assert_eq!(
            everything().visit_map(Everything::sink()).ok(),
            Some(everything()),
            "the struct should walk into its own sink"
        );
    }

    #[test]
    fn a_newtype_with_const_parameters_of_those_names_walks_and_opens() {
        let chunk: Chunk<3, 0, 0, 0, 0> = Chunk([7, 8, 9]);

        assert_eq!(
            walked(|sink| chunk.clone().visit_scalar(sink)),
            frame_of(chunk.clone()),
            "the newtype should walk as `visit` walks it"
        );
        assert_eq!(
            walked(|sink| (&chunk).visit_scalar(sink)),
            frame_of(&chunk),
            "a borrow of the newtype should walk as `visit` walks it"
        );
        assert_eq!(
            chunk.clone().visit_scalar(Chunk::sink()).ok(),
            Some(chunk),
            "the newtype should walk into its own sink"
        );
    }

    #[test]
    fn an_enum_with_const_parameters_of_those_names_walks_and_opens() {
        let level: Level<0, 0, 0, 0> = Level::High;

        assert_eq!(
            walked(|sink| level.visit_scalar(sink)),
            frame_of(level),
            "the enum should walk as `visit` walks it"
        );
        assert_eq!(
            level.visit_scalar(Level::sink()).ok(),
            Some(level),
            "the enum should walk into its own sink"
        );
        assert_ne!(
            Level::<0, 0, 0, 0>::Low,
            level,
            "the two variants should differ"
        );
    }

    #[test]
    fn a_struct_whose_field_type_names_a_constant_of_that_name_walks_and_opens() {
        let block = named_constant::Block { body: [4, 5, 6] };

        assert_eq!(
            walked(|sink| block.clone().visit_map(sink)),
            frame_of(block.clone()),
            "the struct should walk as `visit` walks it"
        );
        assert_eq!(
            block.clone().visit_map(named_constant::Block::sink()).ok(),
            Some(block),
            "the struct should walk into its own sink"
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

mod given_a_field_type_that_passes_self_to_a_macro {
    use super::*;

    fn handle() -> Handle {
        Handle("ada".into())
    }

    #[test]
    fn it_walks_as_the_scalar_that_the_macro_names() {
        assert_eq!(
            handle().visit_scalar(Handle::sink()).ok(),
            Some(handle()),
            "the sink of the newtype should read the scalar back"
        );
        assert_eq!(
            walked(|sink| handle().visit_scalar(sink)),
            frame_of(String::from("ada")),
            "the newtype should write the frame of the `String` that the macro names"
        );
    }

    #[test]
    fn it_walks_by_reference_as_the_same_scalar() {
        let owned = handle();

        assert_eq!(
            (&owned).visit_scalar(Handle::sink()).ok(),
            Some(handle()),
            "a borrowed newtype should walk as the same scalar"
        );
        assert_eq!(
            walked(|sink| (&owned).visit_scalar(sink)),
            frame_of(String::from("ada")),
            "a borrowed newtype should write the frame of the `String` that the macro names"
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
        is_a_scalar::<Handle>();
        is_a_scalar::<&Handle>();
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
