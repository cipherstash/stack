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

/// The plaintext of a declaration that states no plaintext. A
/// [`ciphertext()`](crate::encrypt::ciphertext) with no
/// [`of`](crate::encrypt::Ciphertext::of) has this plaintext.
///
/// A ciphertext of `Unstated` takes a scalar of any kind, or a null. A
/// ciphertext of `Unstated` has no typed output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unstated {}

/// The checks that a ciphertext makes on its value when the code runs.
/// [`Unstated`] and each [`AsValueKind`] type implement this trait.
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

    /// Whether a ciphertext of this plaintext takes the scalar `value`,
    /// with the logical type `ty`.
    fn takes(ty: Option<Logical>, value: &Physical<'_>) -> bool {
        Self::KIND.is_none_or(|kind| kind.holds(ValueKind::of(ty, value)))
    }

    /// Whether a ciphertext of this plaintext takes a null that is sealed
    /// as `null`. A plaintext that is never null takes no null. The
    /// plaintext of a fixed-width kind takes only the typed null of its
    /// type. So its null is as long as its value.
    fn takes_null(null: SealedNull) -> bool {
        Self::NULLABLE && Self::KIND.is_none_or(|kind| kind.sealed_null() == null)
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
    fn untyped_null() -> Option<SealedNull> {
        Self::NULLABLE.then(|| Self::KIND.map_or(SealedNull::Plain, ValueKind::sealed_null))
    }

    /// Whether a ciphertext of this plaintext takes the typed null of `ty`.
    fn takes_typed_null(ty: FixedType) -> bool {
        Self::takes_null(SealedNull::Typed(ty))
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
pub trait TakesNullness<Value> {}

impl TakesNullness<NeverNull> for NeverNull {}
impl TakesNullness<NeverNull> for MaybeNull {}
impl TakesNullness<MaybeNull> for MaybeNull {}

/// A value that a ciphertext of the stated plaintext `T` takes. The value
/// is stored as the scalar type of `T` ([`StoredAs`]). A ciphertext of
/// `Option<T>` takes an `Option` too.
///
/// The scalar type of `T` is a parameter of [`StoredAs`], so a literal
/// with no suffix takes that type. A ciphertext of an `i64` takes `7`.
///
/// Only this crate implements this trait. A private supertrait seals it.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a ciphertext of `{T}` does not take a value of the type `{Self}`",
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

/// A type that a ciphertext of the stated plaintext `T` opens into. The
/// type is stored as the scalar type of `T`, or is an `Option` of one. A
/// plaintext that can be null opens only into an `Option`.
///
/// Only this crate implements this trait. A private supertrait seals it.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a ciphertext of `{T}` does not open into the type `{Self}`",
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
