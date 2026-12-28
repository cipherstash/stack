//! `StoredAs`: the type that a value is stored as.
//!
//! A derived newtype is stored as the type inside it, and a derived
//! fieldless enum as a `u32`. The unit tests of `plaintext::stored` test
//! the types of this crate.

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

#[derive(Encrypt)]
enum Status {
    Active,
    Closed,
}

mod given_a_derived_fieldless_enum {
    use super::*;

    #[test]
    fn is_stored_as_a_u32() {
        stored_as::<Status, u32, NeverNull>();
        stored_as::<&Status, u32, NeverNull>();
        stored_as::<Option<Status>, u32, MaybeNull>();

        for (found, stated) in [
            kinds::<u32, _>(Status::Active),
            kinds::<u32, _>(&Status::Closed),
        ] {
            assert_eq!(
                found,
                Some(stated),
                "a fieldless enum should encrypt as a `u32`"
            );
        }
    }
}

mod given_a_fieldless_enum_beside_a_local_type_named_u32 {
    use super::*;

    /// A local type that shadows the name `u32`. The derive names the
    /// primitive by its full path, so the enum is still stored as a `u32`.
    #[allow(non_camel_case_types, dead_code)]
    type u32 = u64;

    #[derive(Encrypt)]
    enum Shadowed {
        Active,
        Closed,
    }

    #[test]
    fn is_stored_as_the_primitive_u32() {
        stored_as::<Shadowed, ::core::primitive::u32, NeverNull>();
        stored_as::<&Shadowed, ::core::primitive::u32, NeverNull>();
        let (found, stated) = kinds::<::core::primitive::u32, _>(Shadowed::Closed);
        assert_eq!(
            found,
            Some(stated),
            "a fieldless enum beside a local `u32` should encrypt as the primitive `u32`"
        );
        let _ = Shadowed::Active;
    }
}
