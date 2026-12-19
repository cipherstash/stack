//! `Transparent`: a newtype names the type that it wraps once.
//!
//! `#[derive(Encrypt)]` writes an impl of `Transparent` for a newtype and
//! for a borrow of it, and no impl of a shape trait. The blanket impls of
//! this crate over `Transparent` give the newtype the shape of the type
//! inside. `tests/derived_newtype_shapes.rs` tests each shape. This file
//! tests what `Transparent` adds. Those are the type that it names, the
//! value that it moves out, and the impls that do not compile beside the
//! blanket impls. The last test checks that an `Option` outside a newtype
//! walks as the `Option` inside one.

// The borrows are the point: each one picks the impl for a borrow of a
// borrow.
#![allow(clippy::needless_borrows_for_generic_args)]

use std::cell::Cell;

use recipher_aead::frame::FrameWriter;
use recipher_aead::plaintext::{EncryptMap, EncryptSeq};
use recipher_aead::{to_frame, Encrypt, Scalar, Transparent};
use vitaminc_protected::{Buffer, Controlled};

/// The bytes of the frame of `value`.
fn frame_of(value: impl Encrypt) -> Vec<u8> {
    to_frame(value)
        .expect("the value has a frame")
        .risky_ref()
        .to_vec()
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

/// The compiler checks that `T` wraps a value of type `I`.
fn wraps<T: Transparent<Inner = I>, I>() {}

/// An age: a newtype over a `u32`.
#[derive(Encrypt)]
struct Age(u32);

/// A newtype over a newtype over a `u32`.
#[derive(Encrypt)]
struct Years(Age);

/// An email address: a newtype over a `String`.
#[derive(Encrypt)]
struct Email(String);

/// A newtype over a borrowed scalar.
#[derive(Encrypt)]
struct Tagged<'a>(&'a str);

/// A newtype with a type parameter.
#[derive(Encrypt)]
struct Wrapper<T>(T);

mod given_a_derived_newtype {
    use super::*;

    #[test]
    fn it_wraps_the_type_of_its_field() {
        wraps::<Age, u32>();
        wraps::<Email, String>();
        wraps::<Tagged<'static>, &'static str>();
        wraps::<Wrapper<i64>, i64>();
        wraps::<Wrapper<Vec<Email>>, Vec<Email>>();
    }

    #[test]
    fn a_newtype_over_a_newtype_wraps_the_newtype() {
        wraps::<Years, Age>();
        wraps::<Wrapper<Age>, Age>();
    }

    #[test]
    fn a_borrow_of_it_wraps_a_borrow_of_its_field() {
        wraps::<&'static Age, &'static u32>();
        wraps::<&'static Email, &'static String>();
        wraps::<&'static Tagged<'static>, &'static &'static str>();
    }

    #[test]
    fn it_has_the_shape_of_the_type_inside_through_every_newtype() {
        fn is_a_scalar<T: Scalar>() {}
        fn is_a_sequence<T: EncryptSeq>() {}
        is_a_scalar::<Years>();
        is_a_scalar::<Wrapper<Age>>();
        is_a_scalar::<&'static Wrapper<Age>>();
        is_a_sequence::<Wrapper<Vec<Email>>>();
    }

    #[test]
    fn it_writes_the_frame_of_the_scalar_inside_it() {
        assert_eq!(
            frame_of(Years(Age(40))),
            frame_of(40u32),
            "a newtype over a newtype should be stored as the `u32` inside"
        );
        assert_eq!(
            walked(|sink| Years(Age(40)).visit_scalar(sink)),
            frame_of(40u32),
            "the walk through `Transparent` should write the frame of the `u32` inside"
        );
        assert_eq!(
            walked(|sink| (&Tagged("ada")).visit_scalar(sink)),
            frame_of("ada"),
            "a borrow of a newtype should walk as the borrow of its field"
        );
    }
}

/// A type that only this file names: `pub`, inside a private module.
mod digits {
    /// The digits of a PIN.
    #[derive(recipher_aead::Encrypt)]
    pub struct Digits(pub(crate) String);
}

/// A `pub` newtype over a type that other crates cannot name.
#[derive(Encrypt)]
pub struct Pin(digits::Digits);

mod given_a_pub_newtype_over_a_type_in_a_private_module {
    use super::*;

    #[test]
    fn it_wraps_the_type_and_walks_as_the_scalar_inside() {
        wraps::<Pin, digits::Digits>();
        assert_eq!(
            walked(|sink| Pin(digits::Digits("1234".into())).visit_scalar(sink)),
            frame_of("1234"),
            "a `pub` newtype over a type in a private module should walk as the text inside"
        );
    }
}

mod given_a_newtype_with_a_drop_impl {
    use super::*;

    thread_local! {
        /// Whether the last `Token` dropped on this thread held an empty
        /// value. `None` before any `Token` is dropped.
        static DROPPED_EMPTY: Cell<Option<bool>> = const { Cell::new(None) };
    }

    /// A newtype with a `Drop` impl. Its field cannot be moved out, so the
    /// derive takes it with `mem::take` (`#[aead(take)]`).
    #[derive(Encrypt)]
    struct Token(#[aead(take)] String);

    impl Drop for Token {
        fn drop(&mut self) {
            DROPPED_EMPTY.with(|dropped| dropped.set(Some(self.0.is_empty())));
        }
    }

    #[test]
    fn it_is_dropped_holding_an_empty_value_after_a_walk_of_its_shape() {
        let frame = walked(|sink| Token(String::from("example-only")).visit_scalar(sink));

        assert_eq!(
            DROPPED_EMPTY.with(Cell::get),
            Some(true),
            "the walk should take the value, so the newtype holds an empty one when it drops"
        );
        assert_eq!(
            frame,
            frame_of(String::from("example-only")),
            "the walk should write the frame of the value that it took"
        );
    }

    #[test]
    fn it_is_dropped_holding_an_empty_value_after_visit() {
        let frame = frame_of(Token(String::from("example-only")));

        assert_eq!(
            DROPPED_EMPTY.with(Cell::get),
            Some(true),
            "`visit` should take the value, so the newtype holds an empty one when it drops"
        );
        assert_eq!(
            frame,
            frame_of(String::from("example-only")),
            "`visit` should write the frame of the value that it took"
        );
    }
}

mod given_a_borrow_of_a_borrow {
    use super::*;

    #[test]
    fn it_wraps_the_borrow() {
        wraps::<&'static &'static u32, &'static u32>();
        wraps::<&'static &'static str, &'static str>();
    }

    #[test]
    fn it_has_the_shape_of_the_borrow() {
        fn is_a_scalar<T: Scalar>() {}
        fn is_a_sequence<T: EncryptSeq>() {}
        fn is_a_map<T: EncryptMap>() {}
        is_a_scalar::<&'static &'static str>();
        is_a_sequence::<&'static &'static Vec<String>>();
        is_a_map::<&'static &'static std::collections::BTreeMap<String, u32>>();
    }

    #[test]
    fn it_writes_the_frame_of_the_borrow() {
        let text: &str = "ada";
        let list = vec![String::from("admin")];
        let borrowed: &Vec<String> = &list;

        assert_eq!(
            walked(|sink| Scalar::visit_scalar(&text, sink)),
            frame_of(text),
            "`&&str` should walk as the `&str`"
        );
        assert_eq!(
            walked(|sink| EncryptSeq::visit_seq(&borrowed, sink)),
            frame_of(borrowed),
            "`&&Vec<String>` should walk as the `&Vec<String>`"
        );
    }
}

/// A nickname: a newtype over a `String`.
#[derive(Encrypt)]
struct Nickname(String);

/// A newtype over an `Option`. This newtype is not a `ScalarOrNull`, so a
/// sink that takes a scalar or a null does not take it. `Option<Nickname>`
/// is a `ScalarOrNull`.
#[derive(Encrypt)]
struct MaybeNickname(Option<String>);

mod given_a_newtype_over_an_option {
    use super::*;

    #[test]
    fn an_option_outside_a_newtype_writes_the_same_frame() {
        assert_eq!(
            frame_of(Some(Nickname(String::from("ada")))),
            frame_of(MaybeNickname(Some(String::from("ada")))),
            "a `Some` outside the newtype should write the frame of the `Some` inside"
        );
        assert_eq!(
            frame_of(None::<Nickname>),
            frame_of(MaybeNickname(None)),
            "a `None` outside the newtype should write the frame of the `None` inside"
        );
        assert_eq!(
            frame_of(None::<Nickname>),
            frame_of(None::<String>),
            "a `None` of the newtype should write the frame of a `None` of a `String`"
        );
    }
}

// `trybuild` starts rustc and reads the filesystem. Neither can run inside
// Miri's isolated interpreter.
#[cfg(not(miri))]
#[test]
fn a_shape_impl_beside_transparent_does_not_compile() {
    let tests = trybuild::TestCases::new();
    tests.compile_fail("tests/ui/transparent/*.rs");
}
