//! The plaintext that a declaration states, and the values that a
//! ciphertext of a stated plaintext takes.
//!
//! A declaration states its plaintext as an [`AsValueKind`] type: `i32`, or
//! `Option<i32>` for a plaintext that can be null. A ciphertext takes a
//! value that is stored as the scalar type of that type ([`StoredAs`]).

use recipher_aead::plaintext::{
    AsValueKind, FixedType, Logical, MaybeNull, NeverNull, Physical, SealedNull, StoredAs,
    ValueKind,
};
#[cfg(feature = "dynamic")]
use {
    crate::{CipherText, Error, Node},
    recipher_aead::leaf::{read_leaf_item, Item},
    recipher_aead::Plaintext,
    vitaminc_protected::Controlled as _,
};

/// The plaintext of a declaration that states no plaintext. A
/// [`ciphertext()`](crate::encrypt::ciphertext) with no
/// [`of`](crate::encrypt::Ciphertext::of) has this plaintext.
///
/// A ciphertext of `Unstated` takes a scalar of any kind, or a null. A
/// ciphertext of `Unstated` has no typed output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unstated {}

/// The plaintext that a type states: [`Unstated`], or an [`AsValueKind`]
/// type. A ciphertext checks a value against it when the code runs, through
/// [`StatedPlaintext`].
///
/// The compiler checks a value given to `encrypt`. The compiler does not
/// check the value of a field of a record, or of an element of a sequence. The sink
/// of the ciphertext checks those values against `KIND` and `NULLABLE`, before
/// any key request.
///
/// Only this crate implements this trait. A private supertrait seals it.
#[doc(hidden)]
pub trait StatedKind: seal::Stated + 'static {
    /// The kind of the stated type, or `None` for [`Unstated`].
    const KIND: Option<ValueKind>;

    /// Whether the stated plaintext can be null: `true` for [`Unstated`]
    /// and for an `Option`.
    const NULLABLE: bool;
}

/// The plaintext that a declaration states, as a value: its kind, or none,
/// and whether it can be null.
///
/// The ciphertext of a static declaration takes it from its type, through
/// [`StatedKind`]: `of::<Option<u32>>()` states the kind `uint32`, and a
/// null. The ciphertext of a dynamic declaration takes it from the data. The sink of either
/// checks each value against it, with the same code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StatedPlaintext {
    kind: Option<ValueKind>,
    nullable: bool,
}

impl StatedPlaintext {
    /// The plaintext that the type `T` states.
    pub(crate) const fn of<T>() -> Self
    where
        T: StatedKind,
    {
        Self {
            kind: T::KIND,
            nullable: T::NULLABLE,
        }
    }

    /// The plaintext of the kind `kind`. It can be null when `nullable` is
    /// true. The data of a declaration states a plaintext so.
    ///
    /// A caller checks first that a Rust type states `kind`
    /// ([`is_stated_by_a_type`](Self::is_stated_by_a_type)), as a static
    /// declaration can state no other kind.
    #[cfg(feature = "dynamic")]
    pub(crate) const fn of_kind(kind: ValueKind, nullable: bool) -> Self {
        Self {
            kind: Some(kind),
            nullable,
        }
    }

    /// Whether a Rust type of one scalar has `kind` ([`AsValueKind`]).
    /// `uint8`, `array`, `object`, and `json` have none.
    ///
    /// The type of a uuid is `value::Uuid`. It needs the `uuid` feature.
    /// The kind is taken without the feature too, as the data route seals
    /// a uuid without it.
    #[cfg(feature = "dynamic")]
    pub(crate) fn is_stated_by_a_type(kind: ValueKind) -> bool {
        use ValueKind::*;
        matches!(
            kind,
            Bool | Int8
                | Int16
                | Int32
                | Int64
                | Int128
                | UInt16
                | UInt32
                | UInt64
                | UInt128
                | Float32
                | Float64
                | String
                | Bytes
                | Date
                | Timestamp
                | Decimal
                | Uuid
        )
    }

    /// The kind, or `None` for a plaintext that is not stated.
    #[cfg(feature = "dynamic")]
    pub(crate) fn kind(self) -> Option<ValueKind> {
        self.kind
    }

    /// Whether the plaintext can be null.
    #[cfg(feature = "dynamic")]
    pub(crate) fn is_nullable(self) -> bool {
        self.nullable
    }

    /// Whether the scalar `value`, with the logical type `ty`, is read as a
    /// null. A host walks its null as the scalar `(None, Physical::Null)`.
    /// A stated plaintext reads it as a null with no type of its own.
    pub(crate) fn reads_as_null(self, ty: Option<Logical>, value: &Physical<'_>) -> bool {
        self.kind.is_some() && ty.is_none() && matches!(value, Physical::Null)
    }

    /// Whether a ciphertext of this plaintext takes the scalar `value`,
    /// with the logical type `ty`.
    pub(crate) fn takes(self, ty: Option<Logical>, value: &Physical<'_>) -> bool {
        self.kind
            .is_none_or(|kind| kind.holds(ValueKind::of(ty, value)))
    }

    /// Whether a ciphertext of this plaintext takes a null that is sealed
    /// as `null`. A plaintext that is never null takes no null. The
    /// plaintext of a fixed-width kind takes only the typed null of its
    /// type. So its null is as long as its value.
    fn takes_null(self, null: SealedNull) -> bool {
        self.nullable && self.kind.is_none_or(|kind| kind.sealed_null() == null)
    }

    /// How a ciphertext of this plaintext seals a null with no type of its
    /// own, such as the scalar null of a host. `None` when the plaintext
    /// is never null.
    ///
    /// A stated plaintext that can be null seals the null of its own kind
    /// ([`ValueKind::sealed_null`]), because the declaration states the
    /// kind. So the null of a fixed-width kind is as long as its value.
    /// [`Unstated`] seals the plain null, as before a plaintext could be
    /// stated.
    pub(crate) fn untyped_null(self) -> Option<SealedNull> {
        self.nullable
            .then(|| self.kind.map_or(SealedNull::Plain, ValueKind::sealed_null))
    }

    /// Whether a ciphertext of this plaintext takes the typed null of `ty`.
    pub(crate) fn takes_typed_null(self, ty: FixedType) -> bool {
        self.takes_null(SealedNull::Typed(ty))
    }

    /// `opened`, when it is a value that a ciphertext of this plaintext
    /// takes: one scalar of the stated kind, or a null that it seals.
    ///
    /// A static declaration opens into a type that the compiler checks
    /// against the stated type. A dynamic declaration opens into any type. So its decryption checks the opened value here, after the
    /// leaf is authenticated. The check reads the leaf in place and copies
    /// no plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::OpenedType`] when `opened` is of another kind, or is a null
    /// that this plaintext does not take. The leaf authenticated, so the
    /// value was sealed as another kind, not altered.
    #[cfg(feature = "dynamic")]
    pub(crate) fn opened(self, opened: Node<Plaintext>) -> Result<Node<Plaintext>, Error> {
        match self.takes_opened(&opened) {
            true => Ok(opened),
            false => Err(Error::OpenedType {
                expected: self.name(),
            }),
        }
    }

    /// What a value of this plaintext is, for the text of a refusal.
    #[cfg(feature = "dynamic")]
    pub(crate) fn name(self) -> &'static str {
        self.kind.map_or("a scalar or a null", ValueKind::name)
    }

    /// Whether `opened` is one leaf of a value that this plaintext takes.
    #[cfg(feature = "dynamic")]
    fn takes_opened(self, opened: &Node<Plaintext>) -> bool {
        let CipherText::Single(leaf) = opened else {
            return false;
        };
        match read_leaf_item(leaf.risky_ref()) {
            Ok(Item::Scalar(None, Physical::Null)) => self.takes_null(SealedNull::Plain),
            Ok(Item::Scalar(ty, value)) => self.takes(ty, &value),
            Ok(Item::TypedNull(ty)) => self.takes_typed_null(ty),
            Err(_) => false,
        }
    }
}

impl StatedKind for Unstated {
    const KIND: Option<ValueKind> = None;
    const NULLABLE: bool = true;
}

impl<T: AsValueKind> StatedKind for T {
    const KIND: Option<ValueKind> = Some(T::KIND);
    const NULLABLE: bool = T::NULLABLE;
}

/// The plaintext `Self` takes a value whose nullness is `Value`. A
/// plaintext that can be null takes both. A plaintext that is never null
/// takes only a value that is never null.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a type that is never null does not take a value that can be null",
    label = "the value here can be null",
    note = "a declaration of an `Option` opens only into an `Option`",
    note = "a declaration of a value that is never null takes no `Option`"
)]
pub trait TakesNullness<Value> {}

impl TakesNullness<NeverNull> for NeverNull {}
impl TakesNullness<NeverNull> for MaybeNull {}
impl TakesNullness<MaybeNull> for MaybeNull {}

/// A value that a declaration of the stated plaintext `T` takes. The
/// value is stored as the scalar type of `T` ([`StoredAs`]). A declaration
/// of `Option<T>` takes an `Option` too.
///
/// The scalar type of `T` is a parameter of [`StoredAs`], so a literal
/// with no suffix takes that type. A declaration of an `i64` takes `7`.
///
/// Only this crate implements this trait. A private supertrait seals it.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a declaration of `{T}` does not take a value of the type `{Self}`",
    label = "the declaration states `{T}` as its plaintext",
    note = "give a value that is stored as `{T}`: the type itself, a borrow of it, or a newtype over it",
    note = "a plaintext that is not an `Option` takes no `Option`: state `Option<..>` with `of` for a plaintext that can be null"
)]
pub trait ValueOf<T>: seal::Value<T> {}

#[diagnostic::do_not_recommend]
impl<T, V> ValueOf<T> for V
where
    T: AsValueKind,
    V: StoredAs<T::Scalar>,
    T::Null: TakesNullness<<V as StoredAs<T::Scalar>>::Null>,
{
}

/// A type that a declaration of the stated plaintext `T` opens into. The
/// type is stored as the scalar type of `T`, or is an `Option` of one. A
/// plaintext that can be null opens only into an `Option`.
///
/// Only this crate implements this trait. A private supertrait seals it.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a declaration of `{T}` does not open into the type `{Self}`",
    label = "the declaration states `{T}` as its plaintext",
    note = "open it into `{T}`, into a type that is stored as `{T}`, or into an `Option` of one",
    note = "a plaintext that can be null opens only into an `Option`"
)]
pub trait OpensInto<T>: seal::Opens<T> {}

#[diagnostic::do_not_recommend]
impl<T, X> OpensInto<T> for X
where
    T: AsValueKind,
    X: StoredAs<T::Scalar>,
    <X as StoredAs<T::Scalar>>::Null: TakesNullness<T::Null>,
{
}

/// The supertraits that seal [`StatedKind`], [`ValueOf`], and
/// [`OpensInto`]. The module is private, so code outside this crate cannot
/// name them. So that code cannot implement the three traits.
mod seal {
    use recipher_aead::plaintext::{AsValueKind, StoredAs};

    use super::{TakesNullness, Unstated};

    pub trait Stated {}

    impl Stated for Unstated {}

    impl<T: AsValueKind> Stated for T {}

    pub trait Value<T> {}

    impl<T, V> Value<T> for V
    where
        T: AsValueKind,
        V: StoredAs<T::Scalar>,
        T::Null: TakesNullness<<V as StoredAs<T::Scalar>>::Null>,
    {
    }

    pub trait Opens<T> {}

    impl<T, X> Opens<T> for X
    where
        T: AsValueKind,
        X: StoredAs<T::Scalar>,
        <X as StoredAs<T::Scalar>>::Null: TakesNullness<T::Null>,
    {
    }
}

// The Rust types of a date, a timestamp and a decimal need two features.
#[cfg(all(test, feature = "dynamic"))]
mod tests {
    use recipher_aead::plaintext::{AsValueKind, ValueKind};

    use super::StatedPlaintext;
    use crate::value::{Date, Decimal, Timestamp};

    mod given_each_kind {
        use super::*;

        #[test]
        fn a_kind_is_stated_by_a_type_exactly_when_a_rust_type_has_it() {
            let of_a_type = [
                bool::KIND,
                i8::KIND,
                i16::KIND,
                i32::KIND,
                i64::KIND,
                i128::KIND,
                u16::KIND,
                u32::KIND,
                u64::KIND,
                u128::KIND,
                f32::KIND,
                f64::KIND,
                String::KIND,
                Vec::<u8>::KIND,
                Date::KIND,
                Timestamp::KIND,
                Decimal::KIND,
                ValueKind::Uuid,
            ];
            for kind in ValueKind::ALL {
                assert_eq!(
                    StatedPlaintext::is_stated_by_a_type(kind),
                    of_a_type.contains(&kind),
                    "`{kind}` should be stated by a type exactly when a Rust type has it"
                );
            }
        }

        #[test]
        fn a_plaintext_of_a_kind_is_the_plaintext_of_its_type() {
            assert_eq!(
                StatedPlaintext::of_kind(ValueKind::UInt32, true),
                StatedPlaintext::of::<Option<u32>>(),
                "a nullable uint32 should be the plaintext of `Option<u32>`"
            );
            assert_eq!(
                StatedPlaintext::of_kind(ValueKind::UInt32, false),
                StatedPlaintext::of::<u32>(),
                "a uint32 that is never null should be the plaintext of `u32`"
            );
        }
    }
}
