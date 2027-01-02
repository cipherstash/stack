//! The Rust type of each [`ValueKind`], and the type that a value is
//! stored as.
//!
//! A schema names the kind of a column with a [`ValueKind`], such as
//! `int32`. Rust code names the same kind with a type, such as `i32`. That
//! type implements [`AsValueKind`], and so does an `Option` of it, for a column
//! with nulls.
//!
//! [`StoredAs<S>`](StoredAs) says that a value is stored as the scalar
//! type `S`. A `&str` and a `String` are stored as a `String`. So is a
//! derived newtype over a `String`.

use vitaminc_protected::{NonEmpty, Protected, ProtectedRef};
use zeroize::Zeroize;

use super::{Bytes, EncryptRef, Transparent, ValueKind};

/// The [`AsValueKind::Null`] of a type whose values are never null.
#[derive(Clone, Copy, Debug)]
pub enum NeverNull {}

/// The [`AsValueKind::Null`] of an `Option`, whose values can be null.
#[derive(Clone, Copy, Debug)]
pub enum MaybeNull {}

/// The Rust type of one [`ValueKind`], or an `Option` of that type.
///
/// | Kind | Type |
/// |---|---|
/// | `bool` | `bool` |
/// | `int8` to `int128` | `i8`, `i16`, `i32`, `i64`, and `i128` |
/// | `uint16` to `uint128` | `u16`, `u32`, `u64`, and `u128` |
/// | `float32` and `float64` | `f32` and `f64` |
/// | `string` | `String`, and `NonEmpty<String>` |
/// | `bytes` | `Vec<u8>`, and `NonEmpty<Vec<u8>>` |
/// | `date` and `timestamp`, with the feature `jiff` | `Date` and `Timestamp` |
/// | `decimal`, with the feature `rust_decimal` | `Decimal` |
/// | `uuid`, with the feature `uuid` | `Uuid` |
///
/// A [`NonEmpty`] says that the text or the bytes are never empty. The kind
/// is the kind of the value inside. The encrypted form is the same too, so
/// it does not say that the value is never empty. The value is checked when
/// a `NonEmpty` is made, and when one is read.
///
/// A `NonEmpty` has no [`Zeroize`], with these results:
///
/// - A struct that derives `Zeroize` needs `#[zeroize(skip)]` on a
///   `NonEmpty` field. Then `zeroize()` leaves the value in memory.
/// - A call that decrypts into a type with `Zeroize` does not take a
///   `NonEmpty` alone. The decrypt calls of `stack-encrypt` are such calls.
///   The `NonEmpty` can be a field of a struct.
///
/// So for a secret, keep the field of the struct a `String` or a `Vec<u8>`.
/// For an ID that is in the clear, a `NonEmpty` field is fine.
///
/// An `Option<T>` of each type is of the same kind. A value of an
/// `Option<T>` can be null.
///
/// Four kinds have no type. The scalar sources take no `u8` alone, so that
/// a `Vec<u8>` is bytes. So `uint8` has no type. `array`, `object`, and
/// `json` are not the kind of one scalar.
///
/// [`KIND`](Self::KIND) is the kind of a value of the type when the value
/// is encrypted:
///
/// ```
/// use recipher_aead::plaintext::{AsValueKind, ValueKind};
///
/// assert_eq!(i32::KIND, ValueKind::Int32);
/// assert_eq!(<Option<String>>::KIND, ValueKind::String);
/// ```
///
/// Only this crate implements this trait.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the Rust type of a kind",
    label = "a kind is named by the owned type of one scalar, or an `Option` of that type",
    note = "the types are `bool`, an integer other than `u8`, `f32`, `f64`, `String`, `Vec<u8>`, `Date`, `Timestamp`, `Decimal`, `Uuid`, `NonEmpty<String>`, and `NonEmpty<Vec<u8>>`",
    note = "name the type that the value is stored as: `String` for a `&str` or for a newtype over a `String`"
)]
pub trait AsValueKind: sealed::Sealed + Sized + 'static {
    /// The kind of a value of this type.
    const KIND: ValueKind;
    /// Whether a value of this type can be null: `true` for an `Option`.
    const NULLABLE: bool;
    /// Whether an empty text, or empty bytes, is not a value of this type.
    /// `true` for a [`NonEmpty`], and for an `Option` of one.
    ///
    /// A crate that checks a value before it builds one of this type reads
    /// it. The check then refuses what
    /// [`FromScalar`](crate::FromScalar) refuses.
    #[doc(hidden)]
    const REFUSES_EMPTY: bool = false;
    /// [`NeverNull`], or [`MaybeNull`] for an `Option`.
    type Null;
    /// This type, without its `Option`.
    type Scalar: AsValueKind<Scalar = Self::Scalar, Null = NeverNull>;
}

/// A value that is stored as a value of the scalar type `S`.
///
/// `S` is an [`AsValueKind`] type that is never null, such as `i64` or
/// `String`. [`Null`](Self::Null) says whether the value can be null: an
/// `Option<i64>` is stored as an `i64`, with the null [`MaybeNull`]. This
/// crate implements `StoredAs` for these values:
///
/// - each [`AsValueKind`] type, and a borrow of one;
/// - `str`, `[u8]`, `[u8; N]` and [`Bytes`], and a borrow of each array;
/// - a `Protected` of a value, and a `ProtectedRef`;
/// - an `Option` of a value that is never null.
///
/// A derived newtype is stored as the type inside it, through
/// [`Transparent`]. The derive implements `StoredAs<u32>` for a fieldless
/// enum.
///
/// `S` is a parameter of the trait, so an integer literal with no suffix
/// takes the type `S`. A declaration of an `i64` takes `7`.
///
/// A type with a hand-written [`Scalar`](super::Scalar) or
/// [`FromScalar`](crate::FromScalar) impl implements `StoredAs` itself:
///
/// ```
/// use recipher_aead::plaintext::{NeverNull, StoredAs};
/// # struct Celsius(i16);
///
/// impl StoredAs<i16> for Celsius {
///     type Null = NeverNull;
/// }
/// ```
///
/// The null of such a type needs two more things when its kind has a
/// fixed width. The type sets
/// [`EncryptNull::SEALED_NULL`](crate::EncryptNull::SEALED_NULL) to the
/// null of its kind, such as `ValueKind::Int16.sealed_null()`. A
/// declaration of an `Option` of the kind seals that null. When
/// `from_scalar` refuses zero, the type also sets
/// [`FromScalar::NULL_TYPE`](crate::FromScalar::NULL_TYPE) to the same
/// fixed type. An `Option` of the type then reads its own null back.
///
/// A value whose kind can change from one value to the next has no
/// `StoredAs` impl. [`Raw`](super::Raw) is such a value.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not stored as a `{S}`",
    label = "a value of this type is not stored as a `{S}`",
    note = "a value is stored as its owned type: a `&str` as a `String`, and a derived newtype as the type inside it"
)]
pub trait StoredAs<S: AsValueKind<Scalar = S, Null = NeverNull>> {
    /// [`NeverNull`], or [`MaybeNull`] for a value that can be null.
    type Null;
}

macro_rules! as_value_kind {
    ($($ty:ty => $kind:ident $(refuses_empty: $refuses_empty:literal)?),* $(,)?) => {$(
        impl sealed::Sealed for $ty {}

        impl AsValueKind for $ty {
            const KIND: ValueKind = ValueKind::$kind;
            const NULLABLE: bool = false;
            $(const REFUSES_EMPTY: bool = $refuses_empty;)?
            type Null = NeverNull;
            type Scalar = $ty;
        }

        impl StoredAs<$ty> for $ty {
            type Null = NeverNull;
        }

        impl StoredAs<$ty> for &$ty {
            type Null = NeverNull;
        }
    )*};
}

as_value_kind! {
    bool => Bool,
    i8 => Int8, i16 => Int16, i32 => Int32, i64 => Int64, i128 => Int128,
    u16 => UInt16, u32 => UInt32, u64 => UInt64, u128 => UInt128,
    f32 => Float32, f64 => Float64,
    String => String,
    Vec<u8> => Bytes,
    NonEmpty<String> => String refuses_empty: true,
    NonEmpty<Vec<u8>> => Bytes refuses_empty: true,
}
#[cfg(feature = "jiff")]
as_value_kind!(crate::Date => Date, crate::Timestamp => Timestamp);
#[cfg(feature = "rust_decimal")]
as_value_kind!(crate::Decimal => Decimal);
#[cfg(feature = "uuid")]
as_value_kind!(crate::Uuid => Uuid);

impl<T: AsValueKind<Scalar = T, Null = NeverNull>> sealed::Sealed for Option<T> {}

impl<T: AsValueKind<Scalar = T, Null = NeverNull>> AsValueKind for Option<T> {
    const KIND: ValueKind = T::KIND;
    const NULLABLE: bool = true;
    const REFUSES_EMPTY: bool = T::REFUSES_EMPTY;
    type Null = MaybeNull;
    type Scalar = T;
}

impl StoredAs<String> for str {
    type Null = NeverNull;
}

impl StoredAs<String> for &str {
    type Null = NeverNull;
}

impl StoredAs<Vec<u8>> for [u8] {
    type Null = NeverNull;
}

impl StoredAs<Vec<u8>> for &[u8] {
    type Null = NeverNull;
}

impl<const N: usize> StoredAs<Vec<u8>> for [u8; N] {
    type Null = NeverNull;
}

impl<const N: usize> StoredAs<Vec<u8>> for &[u8; N] {
    type Null = NeverNull;
}

impl StoredAs<Vec<u8>> for Bytes<'_> {
    type Null = NeverNull;
}

/// An `Option` of a value that is never null can be null.
impl<S, T> StoredAs<S> for Option<T>
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    T: StoredAs<S, Null = NeverNull>,
{
    type Null = MaybeNull;
}

impl<S, T> StoredAs<S> for &Option<T>
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    T: StoredAs<S, Null = NeverNull>,
{
    type Null = MaybeNull;
}

impl<S, T> StoredAs<S> for Protected<T>
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    T: Zeroize + StoredAs<S>,
{
    type Null = T::Null;
}

impl<S, T> StoredAs<S> for &Protected<T>
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    T: Zeroize + StoredAs<S>,
{
    type Null = T::Null;
}

impl<S, T> StoredAs<S> for ProtectedRef<'_, T>
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    T: ?Sized + EncryptRef + StoredAs<S>,
{
    type Null = T::Null;
}

/// A derived newtype is stored as the type inside it.
impl<S, T> StoredAs<S> for T
where
    S: AsValueKind<Scalar = S, Null = NeverNull>,
    T: Transparent,
    T::Inner: StoredAs<S>,
{
    type Null = <T::Inner as StoredAs<S>>::Null;
}

mod sealed {
    /// Stops code outside this crate from implementing
    /// [`AsValueKind`](super::AsValueKind).
    pub trait Sealed {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plaintext::{Physical, SealedNull};
    use crate::{Encrypt, FromScalar, OwnedFrame};

    /// The kind of `value` when it is encrypted, and the kind of the type
    /// that it is stored as.
    fn kinds<S, V>(value: V) -> (Option<ValueKind>, ValueKind)
    where
        S: AsValueKind<Scalar = S, Null = NeverNull>,
        V: Encrypt + StoredAs<S>,
    {
        let owned = OwnedFrame::of(value).expect("the value should encrypt");
        (owned.frame().kind(), S::KIND)
    }

    /// Whether a value of `T` can be null.
    fn nullable<T: AsValueKind>() -> bool {
        T::NULLABLE
    }

    /// The null that a `None` of `T` seals, and the null of the kind of `T`.
    fn nulls<T: Encrypt + AsValueKind>() -> (SealedNull, SealedNull) {
        (T::SEALED_NULL, T::KIND.sealed_null())
    }

    mod given_each_type_of_a_kind {
        use super::*;

        #[test]
        fn a_value_has_the_kind_of_its_type() {
            for (found, stated) in [
                kinds(true),
                kinds(-7i8),
                kinds(-7i16),
                kinds(-7i32),
                kinds(-7i64),
                kinds(-7i128),
                kinds(7u16),
                kinds(7u32),
                kinds(7u64),
                kinds(7u128),
                kinds(0.5f32),
                kinds(0.5f64),
                kinds(String::from("ada")),
                kinds(vec![1u8, 2, 3]),
                kinds(NonEmpty::new(String::from("ada")).expect("the text is not empty")),
                kinds(NonEmpty::new(vec![1u8, 2, 3]).expect("the bytes are not empty")),
            ] {
                assert_eq!(
                    found,
                    Some(stated),
                    "a value should encrypt as the kind of its type"
                );
            }
        }

        #[test]
        fn a_literal_with_no_suffix_takes_the_type_that_it_is_stored_as() {
            for (found, stated) in [
                kinds::<i8, _>(-7),
                kinds::<i64, _>(-7),
                kinds::<u16, _>(7),
                kinds::<u128, _>(7),
                kinds::<f32, _>(0.5),
                kinds::<i64, _>(&7),
            ] {
                assert_eq!(
                    found,
                    Some(stated),
                    "a literal should encrypt as the type that it is stored as"
                );
            }
        }

        #[cfg(feature = "jiff")]
        #[test]
        fn a_date_and_a_timestamp_have_the_kind_of_their_type() {
            let date = kinds(crate::Date::new(jiff::civil::date(2026, 12, 27)));
            let timestamp = kinds(
                crate::Timestamp::new(jiff::Timestamp::UNIX_EPOCH)
                    .expect("the epoch should be in range"),
            );
            assert_eq!(date.0, Some(date.1), "a date should encrypt as `date`");
            assert_eq!(
                timestamp.0,
                Some(timestamp.1),
                "a timestamp should encrypt as `timestamp`"
            );
        }

        #[cfg(feature = "rust_decimal")]
        #[test]
        fn a_decimal_has_the_kind_of_its_type() {
            let (found, stated) = kinds(crate::Decimal::new(rust_decimal::Decimal::new(125, 2)));
            assert_eq!(found, Some(stated), "a decimal should encrypt as `decimal`");
        }

        #[cfg(feature = "uuid")]
        #[test]
        fn a_uuid_has_the_kind_of_its_type() {
            let (found, stated) = kinds(crate::Uuid::new(uuid::Uuid::nil()));
            assert_eq!(found, Some(stated), "a UUID should encrypt as `uuid`");
        }

        #[test]
        fn a_none_seals_the_null_of_its_kind() {
            for (sealed, of_kind) in [
                nulls::<bool>(),
                nulls::<i8>(),
                nulls::<i32>(),
                nulls::<i128>(),
                nulls::<u16>(),
                nulls::<u128>(),
                nulls::<f32>(),
                nulls::<f64>(),
                nulls::<String>(),
                nulls::<Vec<u8>>(),
                nulls::<NonEmpty<String>>(),
                nulls::<NonEmpty<Vec<u8>>>(),
            ] {
                assert_eq!(
                    sealed, of_kind,
                    "a `None` should seal the null of the kind of its type"
                );
            }
        }

        /// Whether `T` refuses an empty value, and whether it says so.
        fn refuses_empty<T>(empty: Physical<'_>) -> (bool, bool)
        where
            T: AsValueKind + FromScalar,
        {
            (T::from_scalar(None, empty).is_none(), T::REFUSES_EMPTY)
        }

        #[test]
        fn says_that_it_refuses_an_empty_value_when_it_does() {
            for (answers, refuses) in [
                (refuses_empty::<String>(Physical::Text("")), false),
                (refuses_empty::<Vec<u8>>(Physical::Bytes(&[])), false),
                (refuses_empty::<NonEmpty<String>>(Physical::Text("")), true),
                (
                    refuses_empty::<NonEmpty<Vec<u8>>>(Physical::Bytes(&[])),
                    true,
                ),
            ] {
                assert_eq!(answers, (refuses, refuses), "the two should agree");
            }
            assert_eq!(
                [
                    <Option<String>>::REFUSES_EMPTY,
                    <Option<NonEmpty<String>>>::REFUSES_EMPTY,
                ],
                [false, true],
                "an `Option` has the answer of its scalar"
            );
        }

        #[test]
        fn an_option_is_of_the_kind_of_its_scalar() {
            assert_eq!(
                <Option<u64>>::KIND,
                ValueKind::UInt64,
                "an `Option<u64>` should be of the kind `uint64`"
            );
            assert!(
                nullable::<Option<u64>>(),
                "a value of an `Option<u64>` should be able to be null"
            );
            assert!(
                !nullable::<u64>(),
                "a value of a `u64` should never be null"
            );
        }
    }

    mod given_a_value_of_another_type {
        use super::*;

        // The borrows are the point: each one picks the impl for a borrow.
        #[allow(clippy::needless_borrows_for_generic_args)]
        #[test]
        fn a_borrowed_value_is_stored_as_its_owned_type() {
            for (found, stated) in [
                kinds("ada"),
                kinds(&String::from("ada")),
                kinds(&7u32),
                kinds(&[1u8, 2, 3][..]),
                kinds([1u8, 2, 3]),
                kinds(&[1u8, 2, 3]),
                kinds(Bytes(&[1u8, 2, 3])),
            ] {
                assert_eq!(
                    found,
                    Some(stated),
                    "a borrowed value should encrypt as the kind of its owned type"
                );
            }
        }

        #[test]
        fn a_protected_value_is_stored_as_the_value_inside_it() {
            let (found, stated) = kinds(Protected::new(String::from("ada")));
            assert_eq!(
                found,
                Some(stated),
                "a `Protected<String>` should encrypt as a `String`"
            );
        }
    }
}
