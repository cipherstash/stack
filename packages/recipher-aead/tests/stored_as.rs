//! `StoredAs`: the type that a value is stored as.
//!
//! A derived newtype is stored as the type inside it. The unit tests of
//! `plaintext::stored` test the types of this crate.

use recipher_aead::plaintext::{AsValueKind, MaybeNull, NeverNull, StoredAs, ValueKind};
use recipher_aead::{Encrypt, OwnedFrame};

/// The kind of `value` when it is encrypted, and the kind of the type that
/// it is stored as.
fn kinds<S, V>(value: V) -> (Option<ValueKind>, ValueKind)
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    V: Encrypt + StoredAs<S>,
{
    let owned = OwnedFrame::of(value).expect("the value should encrypt");
    (owned.frame().kind(), S::KIND)
}

/// A value of `V` is stored as `S`. Its null is `N`.
fn stored_as<V, S, N>()
where
    V: StoredAs<S, Null = N>,
    S: AsValueKind<Scalar = S, Null = NeverNull>,
{
}

#[derive(Encrypt)]
struct Email(String);

#[derive(Encrypt)]
struct Age(u32);

#[derive(Encrypt)]
struct Nickname(Option<String>);

mod given_a_derived_newtype {
    use super::*;

    #[test]
    fn is_stored_as_the_type_inside_it() {
        stored_as::<Email, String, NeverNull>();
        stored_as::<&Email, String, NeverNull>();
        stored_as::<Age, u32, NeverNull>();
        stored_as::<Option<Email>, String, MaybeNull>();
        stored_as::<Nickname, String, MaybeNull>();

        for (found, stated) in [
            kinds::<String, _>(Email(String::from("ada@example.com"))),
            kinds::<u32, _>(Age(36)),
        ] {
            assert_eq!(
                found,
                Some(stated),
                "a newtype should encrypt as the kind of the type inside it"
            );
        }
    }
}
