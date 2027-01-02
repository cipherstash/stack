//! The order indexes as declarations: [`ore()`], [`ope()`], and
//! [`ore_block()`].

use std::marker::PhantomData;

use recipher_aead::plaintext::{
    AsValueKind, Checked, FixedType, Logical, MaybeNull, NeverNull, Physical, ScalarOrNullOnly,
    Sink, TakesNull, TakesScalar,
};
use recipher_aead::EncryptRef;
use recipher_normalize::{Normalize as _, NormalizeError};
use vitaminc_hmac::HmacSha256Prf;
use vitaminc_ore::target::{EncodingEquality, Exact, Folded, Normalized};
use vitaminc_ore::{Order, OrderPlaintext};
use vitaminc_prf::{Context, IntoPrfContext as _};
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::context::CallerContext;
use crate::context::{IntoPath, OuterContext};
#[cfg(all(feature = "dynamic", feature = "test-support"))]
use crate::dynamic::DynamicIndex;
use crate::encrypt::adapters::{
    IndexDeclaration, IndexPlaintext, IndexPlaintextOf, Nullness, TakesValue, TakesValueOf,
};
use crate::encrypt::operations::query::{QueryOf, TakesQuery};
use crate::encrypt::operations::{not_a_scalar, wrong_type};
use crate::encrypt::traits::{stage_any_shape, StageError};
#[cfg(feature = "dynamic")]
use crate::encrypt::{
    adapters::{plaintext_of_type_with, IndexStatedPlaintext},
    StatedPlaintext,
};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling, StatedKind, Unstated, WalkError,
};
use crate::index::{self, target_of, TermError};
use crate::kms::MaybeSend;
use crate::op::{
    Answer, AnswersEachOperator, Between, Eq, Gt, Gte, Input, Lt, Lte, Matches, No, Operator,
    OperatorAnswer, QueryTerm, QueryToken, Supports, Yes,
};
use crate::target::{Encryption, Index, IndexSpec, Ope, Ore, OreBlock, WipeSource};
#[cfg(feature = "rust_decimal")]
use crate::value::Decimal;
#[cfg(feature = "jiff")]
use crate::value::{Date, Timestamp};
use crate::{Encrypt, Error, KeysetCipher, Label, Orderable, Pending, StackCipherText};

/// Derive the ORE term of a value of the type `T`: the order index [`Ore`],
/// as a declaration.
///
/// The type parameter is the type of the value, and the caller names it:
/// `ore::<u32>()`. The term is the one that
/// [`OreTerm`](crate::index::OreTerm) describes, for that type. The index
/// answers `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`.
/// Over every type except text it answers `op::Eq` too, so a declaration
/// with it takes no [`equality()`](crate::encrypt::equality). Over text it
/// does not answer `op::Eq`: its terms fold case and accents. The docs of
/// [`Ore`] say what the term is.
///
/// The term is written under the key `ore`, the key of [`IndexSpec::Ore`].
/// The term is derived under the context of a term: the paths and the
/// partitions of the declaration. A bind is never in it.
///
/// Give it to a ciphertext with
/// [`index`](crate::encrypt::Declaration::index), to store the term beside
/// the ciphertext:
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, ore, Declaration as _};
/// use stack_encrypt::segment;
///
/// let age = ciphertext().index(ore::<u32>()).path(segment!("age"));
/// # let _ = age;
/// ```
///
/// Alone, with a path, it is a declaration that writes the term only. The
/// term equals the term that the same context stores beside a ciphertext.
///
/// The type `T` is an [`OrderValue`]. The term of a value depends on its
/// type, so the caller names `T`, and `ore()` alone does not compile. A
/// call takes a `T`, or a reference to one. An index of `String` takes a
/// `&str` too. An integer literal takes the type `T`, so a query of `40`
/// is a query of a `T`.
///
/// In a field of a record, or an element of a sequence, the compiler does
/// not check the value. Where no plaintext is stated, the index converts
/// each scalar to `T`, as a record plan converts a value to the type of
/// its field. A stated plaintext takes a scalar of its own kind
/// only. A scalar that does not convert, or is not of the stated kind, is
/// refused with
/// [`Reason::FieldType`](crate::error::refusal::Reason::FieldType), before
/// any key is requested.
pub fn ore<T: OrderValue>() -> OrderIndex<Ore, T::Declared> {
    OrderIndex::new(Ore)
}

/// Derive the OPE term of a value of the type `T`: the order index
/// [`Ope`], as a declaration.
///
/// The term is the one that [`OpeTerm`](crate::index::OpeTerm) describes,
/// for that type. The index answers the operators that [`ore()`] answers.
/// The docs of [`Ope`] say what the term is.
///
/// The term is written under the key `ope`, the key of [`IndexSpec::Ope`].
/// The context of the term and the values that the index takes are as for
/// [`ore()`].
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, ope, Declaration as _};
/// use stack_encrypt::segment;
///
/// let age = ciphertext().index(ope::<u32>()).path(segment!("age"));
/// # let _ = age;
/// ```
pub fn ope<T: OrderValue>() -> OrderIndex<Ope, T::Declared> {
    OrderIndex::new(Ope)
}

/// Derive the block ORE term of a value of the type `T`: the order index
/// [`OreBlock`], as a declaration.
///
/// The term is the one that [`OreBlockTerm`](crate::index::OreBlockTerm)
/// describes, for that type. The index answers the operators that
/// [`ore()`] answers. The docs of [`OreBlock`] say what the term is.
///
/// The term is written under the key `ore_block`, the key of
/// [`IndexSpec::OreBlock`]. The context of the term and the values that
/// the index takes are as for [`ore()`]. Text whose fold is longer than
/// 1023 bytes is refused with [`TermError::OreBlockTooLong`]. Text that
/// ends in NUL is refused with [`TermError::OreBlockTrailingNul`]. No key
/// is requested for a refused value.
///
/// When a value is encrypted, the error is [`Error::Input`], with the
/// `TermError` as the cause of
/// [`IndexRefused`](crate::error::refusal::Error::IndexRefused). A query
/// returns the `TermError` as [`Error::Term`].
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, ore_block, Declaration as _};
/// use stack_encrypt::segment;
///
/// let name = ciphertext().index(ore_block::<String>()).path(segment!("name"));
/// # let _ = name;
/// ```
pub fn ore_block<T: OrderValue>() -> OrderIndex<OreBlock, T::Declared> {
    OrderIndex::new(OreBlock)
}

/// An order index of a declaration: the scheme `S` over values of the type
/// `T`. [`ore()`], [`ope()`], and [`ore_block()`] return one. The scheme
/// is [`Ore`], [`Ope`], or [`OreBlock`].
pub struct OrderIndex<S, T> {
    scheme: S,
    value: PhantomData<fn() -> T>,
}

impl<S, T> OrderIndex<S, T> {
    /// The order index of `scheme` over values of `T`.
    pub(crate) fn new(scheme: S) -> Self {
        Self {
            scheme,
            value: PhantomData,
        }
    }
}

// By hand, so that `T` need not be `Clone`. An `OrderIndex` has no value
// of `T` in it. The fields of an `OrderIndex` are its scheme, a unit
// struct, and a `PhantomData`. `T` only names the declared type. So a copy
// of an `OrderIndex` copies no plaintext.
impl<S: Copy, T> Clone for OrderIndex<S, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Copy, T> Copy for OrderIndex<S, T> {}

/// The scheme of an order index: the output key of its term, what it
/// refuses of an order encoding, and the term that it derives from one.
///
/// [`Ore`], [`Ope`], and [`OreBlock`] implement this trait. An order index
/// holds its scheme as a value, and calls its methods. The rest of an
/// order index is the same for the three, so it is written once.
///
/// A scheme says which operators it answers ([`AnswersEachOperator`]). An
/// order index answers the same, but for `op::Eq`. The answer of an order
/// index to `op::Eq` is [`AnswersEq`](Self::AnswersEq): it depends on the
/// scheme and on the declared type.
///
/// The module of the trait is private, so only this crate implements it.
pub trait OrderScheme: AnswersEachOperator + Copy + Send + Sync + 'static {
    /// Whether an order index of this scheme over `T` answers `op::Eq`:
    /// [`Yes`] when two of its terms are equal exactly when the two values
    /// are equal.
    type AnswersEq<T: OrderValue>: Answer;

    /// The scheme as data. Its [`output_key`](IndexSpec::output_key) is the output key of
    /// the term: `ore`, `ope`, or `ore_block`.
    fn spec(self) -> IndexSpec;

    /// Why the scheme refuses `encoding`. No key is needed to check it.
    ///
    /// # Errors
    ///
    /// The reason that the scheme has no term for `encoding`.
    fn check(self, encoding: &OrderPlaintext) -> Result<(), TermError>;

    /// The term of this scheme for a value of the type `T`:
    /// [`OreTerm<T>`](crate::index::OreTerm),
    /// [`OpeTerm<T>`](crate::index::OpeTerm), or
    /// [`OreBlockTerm<T>`](crate::index::OreBlockTerm).
    type Term<T: OrderValue>: crate::output::Term + Into<Vec<u8>> + MaybeSend;

    /// The term of `encoding` under the key `prf` and `context`.
    ///
    /// # Errors
    ///
    /// Why the scheme or the PRF failed.
    fn derive<T: OrderValue>(
        self,
        prf: &HmacSha256Prf,
        encoding: &OrderPlaintext,
        context: Context<'_>,
    ) -> Result<Self::Term<T>, TermError>;
}

/// A CLLW ORE term is defined for every encoding of an [`Orderable`] type.
/// The term is the raw CLLW ciphertext, as [`OreTerm::as_bytes`] gives it.
///
/// [`OreTerm::as_bytes`]: crate::index::OreTerm::as_bytes
impl OrderScheme for Ore {
    /// A CLLW ORE term is deterministic. Two terms are equal exactly when the
    /// encodings are equal.
    type AnswersEq<T: OrderValue> = EqualityAnswerOf<T>;

    fn spec(self) -> IndexSpec {
        IndexSpec::Ore
    }

    fn check(self, _: &OrderPlaintext) -> Result<(), TermError> {
        Ok(())
    }

    type Term<T: OrderValue> = index::OreTerm<T>;

    fn derive<T: OrderValue>(
        self,
        prf: &HmacSha256Prf,
        encoding: &OrderPlaintext,
        context: Context<'_>,
    ) -> Result<index::OreTerm<T>, TermError> {
        index::ore(prf, encoding, context).map(index::OreTerm::new)
    }
}

/// As for [`Ore`]. The term is the raw CLLW ciphertext, as
/// [`OpeTerm::as_bytes`] gives it.
///
/// [`OpeTerm::as_bytes`]: crate::index::OpeTerm::as_bytes
impl OrderScheme for Ope {
    /// A CLLW OPE term is deterministic. Two terms are equal exactly when the
    /// encodings are equal.
    type AnswersEq<T: OrderValue> = EqualityAnswerOf<T>;

    fn spec(self) -> IndexSpec {
        IndexSpec::Ope
    }

    fn check(self, _: &OrderPlaintext) -> Result<(), TermError> {
        Ok(())
    }

    type Term<T: OrderValue> = index::OpeTerm<T>;

    fn derive<T: OrderValue>(
        self,
        prf: &HmacSha256Prf,
        encoding: &OrderPlaintext,
        context: Context<'_>,
    ) -> Result<index::OpeTerm<T>, TermError> {
        index::ope(prf, encoding, context).map(index::OpeTerm::new)
    }
}

/// Block ORE refuses text whose encoding is too long, or ends in NUL. The
/// term is the serialised ore-rs ciphertext, as
/// [`OreBlockTerm::as_bytes`] gives it.
///
/// [`OreBlockTerm::as_bytes`]: crate::index::OreBlockTerm::as_bytes
impl OrderScheme for OreBlock {
    /// Block ORE compares two terms as equal exactly when the encodings are
    /// equal. It refuses text that ends in NUL, which its padding would tie.
    /// The bytes of two terms differ, so a database compares them with the
    /// block ORE comparator.
    type AnswersEq<T: OrderValue> = EqualityAnswerOf<T>;

    fn spec(self) -> IndexSpec {
        IndexSpec::OreBlock
    }

    fn check(self, encoding: &OrderPlaintext) -> Result<(), TermError> {
        index::ore_block_takes(encoding)
    }

    type Term<T: OrderValue> = index::OreBlockTerm<T>;

    fn derive<T: OrderValue>(
        self,
        prf: &HmacSha256Prf,
        encoding: &OrderPlaintext,
        context: Context<'_>,
    ) -> Result<index::OreBlockTerm<T>, TermError> {
        index::ore_block(prf, encoding, context).map(index::OreBlockTerm::derived)
    }
}

/// What the walk stages for an order term: the order encoding of the one
/// scalar, or `None` for a null. The bytes of an encoding are wiped when it
/// is dropped.
///
/// Only the sink of an order term makes one. The type is public because
/// it is an associated type of a public trait. Its field is private, so no
/// caller outside this module reads the encoding.
pub struct OrderStaged(Option<OrderPlaintext>);

impl OrderStaged {
    /// The order encoding of one scalar at the target of the declared type
    /// `T`, if `scheme` takes it.
    ///
    /// The walk gives a scalar at the type of the value. A value of the
    /// declared type has the term that the older index derives for that
    /// type. A value of another type, such as a frame built at run time,
    /// is converted exactly to `T`. A record plan converts a value to the
    /// type of its field in the same way:
    ///
    /// - An integer of any width takes the target of an integer `T`, if it
    ///   fits. `34u16` under `ore::<u32>()` has the term of `34u32`.
    /// - A float of either width takes the target of a float `T`.
    /// - Text, a date, a timestamp, and a decimal take only a target of
    ///   their own kind.
    ///
    /// # Errors
    ///
    /// Each error stops the walk:
    ///
    /// - [`Unencryptable::WrongType`](recipher_aead::Unencryptable::WrongType)
    ///   for a scalar that does not convert to `T`, or that has no order,
    ///   such as a boolean. On its way out, each field and each element
    ///   puts its step in front of the place. So the error names where the
    ///   scalar is, with
    ///   [`Reason::FieldType`](crate::error::refusal::Reason::FieldType).
    /// - The [`TermError`] of text with no normal form, or of an encoding
    ///   that `scheme` does not take. The error names its place in the
    ///   same way. The crate's error is
    ///   [`IndexRefused`](crate::error::refusal::Error::IndexRefused), with
    ///   the `TermError` as its cause.
    fn encode<S: OrderScheme, T: OrderValue>(
        scheme: S,
        ty: Option<Logical>,
        value: Physical<'_>,
    ) -> Result<Self, WalkError> {
        match Order::new(target_of::<T>()).normalize(ty, value) {
            Ok(encoding) => match scheme.check(&encoding) {
                Ok(()) => Ok(Self(Some(encoding))),
                Err(error) => Err(error.into_walk_error()),
            },
            Err(
                NormalizeError::Mismatch | NormalizeError::OutOfRange | NormalizeError::NoDomain,
            ) => Err(wrong_type()),
            Err(error) => Err(TermError::Normalize(error).into_walk_error()),
        }
    }
}

/// The sink of an order term of `scheme` over the declared type `T`: one
/// scalar, or a null. It returns the order encoding of the scalar at the
/// target of `T`.
///
/// Every value that the index refuses stops the walk, before any key is
/// requested. A scalar that does not convert to `T` names its place.
///
/// The sink of an order index in a declaration whose plaintext is never
/// null refuses a null. See [`IndexDeclaration::sink_for`].
pub struct OrderSink<S, T> {
    scheme: S,
    takes_null: bool,
    declared: PhantomData<fn() -> T>,
}

/// An order term takes a scalar or a null. `checked()` returns a sink that
/// refuses every other shape when the code runs, as the sink of a
/// ciphertext does.
impl<S: OrderScheme, T: OrderValue> Sink for OrderSink<S, T> {
    type Ok = OrderStaged;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

/// A host walks its null as the scalar `(None, Physical::Null)`. That
/// means what a call to `null()` means. So it has no order term either.
impl<S: OrderScheme, T: OrderValue> TakesScalar for OrderSink<S, T> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<OrderStaged, WalkError> {
        match (ty, value) {
            (None, Physical::Null) => self.null(),
            _ => OrderStaged::encode::<S, T>(self.scheme, ty, value),
        }
    }
}

/// A null has no order term. In a declaration whose plaintext is never
/// null, the sink refuses the null as `wrong_type`.
impl<S: OrderScheme, T: OrderValue> TakesNull for OrderSink<S, T> {
    fn null(self) -> Result<OrderStaged, WalkError> {
        if self.takes_null {
            Ok(OrderStaged(None))
        } else {
            Err(wrong_type())
        }
    }

    fn typed_null(self, _: FixedType) -> Result<OrderStaged, WalkError> {
        self.null()
    }
}

/// A type that an order index is declared over: the `T` of
/// [`ore::<T>()`](ore()), [`ope::<T>()`](ope()), and
/// [`ore_block::<T>()`](ore_block()).
///
/// The types are the owned [`Orderable`] types whose target a declaration
/// derives a term for:
///
/// | Kind | The types |
/// |---|---|
/// | An integer of 16 bits or wider | `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `i128`, `u128` |
/// | A float | `f32`, `f64` |
/// | Text | `String` |
/// | A date and a timestamp, with the `jiff` feature | `value::Date`, `value::Timestamp` |
/// | A decimal, with the `rust_decimal` feature | `value::Decimal` |
///
/// A query stores its own copy of the value, and wipes it after use. So
/// the type is owned, with [`Zeroize`]. A reference is not a
/// declared type. An index of `String` takes a `&str`, and an index of
/// `u32` takes a `&u32`.
///
/// Each type is the Rust type of its kind ([`AsValueKind`]), and never null.
/// So a declaration can state it with
/// [`of`](crate::encrypt::Ciphertext::of): `of::<u32>()`, or
/// `of::<Option<u32>>()` for a plaintext that can be null.
///
/// A uuid is `Orderable` when another crate in the build turns on the
/// `uuid` feature of vitaminc-ore. It is still not an `OrderValue`, so an
/// order index over a uuid does not compile in any build.
///
/// The text of the trait is the compiler's message for another type, such
/// as a `bool`, an `i8`, bytes, a uuid, or an `Option`. Only this crate
/// implements this trait.
#[diagnostic::on_unimplemented(
    message = "an order index is not declared over `{Self}`",
    label = "an order index is declared over the type of a value that it orders",
    note = "an order index is declared over an integer of 16 bits or wider, a float, `String`, `value::Date`, `value::Timestamp`, or `value::Decimal`: `ore::<u32>()`",
    note = "name the owned type, and not a reference: `ore::<String>()` takes a `&str` too",
    note = "a boolean and an 8-bit integer have too few values for an order term, and no ordering compares bytes or a uuid",
    note = "a null has no order term: name the type of a present value. State `Option<T>` with `of` for a plaintext that can be null: `ciphertext().of::<Option<u32>>().index(ore::<u32>())`"
)]
pub trait OrderValue:
    Orderable<Target: vitaminc_ore::StaticTarget + EncodingEquality<Equality: EqualityAnswer>>
    + AsValueKind<Scalar = Self, Null = NeverNull>
    + EncryptRef
    + Zeroize
    + Sized
    + 'static
{
    /// The type itself.
    ///
    /// [`ore()`] returns an order index over `T::Declared`, and not over
    /// `T`. The compiler does not infer `T` through this type. So the
    /// caller names `T`, as in `ore::<u32>()`, and the compiler never takes
    /// the type from a value. An integer literal would give an `i32`. Its
    /// terms would not compare with the terms of a `u32`.
    type Declared: OrderValue;
}

/// The one list of the types that an order index is declared over. It gives
/// the list to the macro `$callback`.
///
/// Each entry is `Variant: type`. The variant is the name of the
/// `ValueKind` of the type. An entry has the `cfg` of the feature that the
/// type needs, if it needs one. The list names each type by its short name,
/// so a module that uses the list imports the types.
///
/// These are written from the list:
///
/// - the impls of [`OrderValue`];
/// - with the `dynamic` feature, the enum `OrderTerms`, and the match from a
///   `ValueKind` to the type of an order index.
///
/// Bytes and a uuid are not in the list.
macro_rules! order_value_types {
    ($callback:ident) => {
        $callback! {
            Int16: i16,
            UInt16: u16,
            Int32: i32,
            UInt32: u32,
            Int64: i64,
            UInt64: u64,
            Int128: i128,
            UInt128: u128,
            Float32: f32,
            Float64: f64,
            String: String,
            #[cfg(feature = "jiff")]
            Date: Date,
            #[cfg(feature = "jiff")]
            Timestamp: Timestamp,
            #[cfg(feature = "rust_decimal")]
            Decimal: Decimal,
        }
    };
}
#[cfg(feature = "dynamic")]
pub(crate) use order_value_types;

/// Each type in the list is an [`OrderValue`]. The compiler checks the
/// bounds of the trait for each one: the sink stages a scalar at its
/// target, the target says what equal encodings mean, and the type has
/// [`Zeroize`].
///
/// The list is written out, and not a blanket impl over [`Orderable`]. For
/// a blanket impl, the compiler gives the message of a bound of the impl,
/// such as `Orderable`, and not the message of this trait.
macro_rules! order_values {
    ($($(#[$gate:meta])? $variant:ident: $value:ty),+ $(,)?) => {$(
        $(#[$gate])?
        impl OrderValue for $value {
            type Declared = $value;
        }
    )+};
}
order_value_types!(order_values);

/// A value that an order index over `T` takes: a `T`, or a reference to
/// one. An order index over `String` takes a `&str` too.
///
/// `NULLNESS` is the nullness of the plaintext of the declaration. Under a
/// plaintext that can be null ([`MaybeNull`]), the index takes an `Option`
/// of such a value too, or a reference to that `Option`. A null has no
/// order term. Under a plaintext that is never null ([`NeverNull`]), the
/// index takes no `Option`.
///
/// A literal takes the declared type. For an order index over `u32`, `65`
/// is a `u32`. A pair such as `(18, 65)` is two of them.
///
/// The text of the trait is the compiler's message for a value of another
/// type. Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "an order index over `{T}` does not take a `{Self}`",
    label = "the order index of this declaration is over `{T}`",
    note = "the terms of two types do not compare: give a `{T}`, or a reference to one",
    note = "an integer literal with no suffix, such as `65`, takes the type of the order index",
    note = "a null has no order term: an order index takes an `Option` only when the declaration states a plaintext that can be null, such as `ciphertext().of::<Option<{T}>>()`"
)]
pub trait OrderValueOf<T, NULLNESS = NeverNull>: Encrypt + PrivateTrait<T> {}

// Each impl of `PrivateTrait<T>` is for the type of an impl of
// `OrderValueOf<T>`. The parameter is the declared type, so an impl here
// gives a type nothing that another trait takes.
impl<T> PrivateTrait<T> for T where T: OrderValue {}

impl<T> PrivateTrait<T> for &T where T: OrderValue {}

impl PrivateTrait<String> for &str {}

impl<T, V> PrivateTrait<T> for Option<V>
where
    T: OrderValue,
    V: OrderValueOf<T>,
{
}

impl<T, V> PrivateTrait<T> for &Option<V>
where
    T: OrderValue,
    V: OrderValueOf<T>,
{
}

#[diagnostic::do_not_recommend]
impl<T, NULLNESS> OrderValueOf<T, NULLNESS> for T where T: OrderValue {}

#[diagnostic::do_not_recommend]
impl<'a, T, NULLNESS> OrderValueOf<T, NULLNESS> for &'a T
where
    T: OrderValue,
    &'a T: Encrypt,
{
}

impl<NULLNESS> OrderValueOf<String, NULLNESS> for &str {}

/// Under a plaintext that can be null, an `Option` of a value that the
/// index takes. `None` has no order term.
#[diagnostic::do_not_recommend]
impl<T, V> OrderValueOf<T, MaybeNull> for Option<V>
where
    T: OrderValue,
    V: OrderValueOf<T>,
{
}

/// Under a plaintext that can be null, a reference to an `Option` of a
/// value that the index takes.
#[diagnostic::do_not_recommend]
impl<'a, T, V> OrderValueOf<T, MaybeNull> for &'a Option<V>
where
    T: OrderValue,
    V: OrderValueOf<T>,
    &'a Option<V>: Encrypt,
{
}

/// A value that a query of an order index over `T` takes. The query stores
/// it as an owned `T`, and wipes it after use. The query takes a `T`, a
/// reference to a `T` that can be copied, or a `&str` for `String`.
///
/// A `value::Date` and a `value::Timestamp` cannot be copied. A query
/// takes one by value.
///
/// Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a query of an order index over `{T}` does not take a `{Self}`",
    label = "the order index of this declaration is over `{T}`",
    note = "the terms of two types do not compare: give a `{T}`",
    note = "an integer literal with no suffix, such as `65`, takes the type of the order index",
    note = "a query stores its own copy of the value: a `value::Date` or a `value::Timestamp` cannot be copied, so give it by value"
)]
pub trait QueryValueOf<T>: OrderValueOf<T> {
    /// The value as an owned `T`.
    fn into_declared(self) -> T;
}

#[diagnostic::do_not_recommend]
impl<T> QueryValueOf<T> for T
where
    T: OrderValue,
{
    fn into_declared(self) -> T {
        self
    }
}

#[diagnostic::do_not_recommend]
impl<'a, T> QueryValueOf<T> for &'a T
where
    T: OrderValue + Clone,
    &'a T: Encrypt,
{
    fn into_declared(self) -> T {
        self.clone()
    }
}

impl QueryValueOf<String> for &str {
    fn into_declared(self) -> String {
        self.to_owned()
    }
}

impl<S, T> PrivateTrait for OrderIndex<S, T> {}

impl<S, T, V> PrivateTrait<QueryOf<V>> for OrderIndex<S, T>
where
    T: OrderValue,
    V: QueryValueOf<T>,
{
}

/// An index has no context of its own, and takes no value from the caller.
impl<S, T> Declaration for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A term alone takes a path, as a ciphertext does.
impl<S, T> PathDeclaration for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
}

/// The first segment of a path can be a label, or not.
impl<S, T, Segment> PathLabelling<Segment> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
}

/// A term alone takes a partition after its path. A term alone takes no
/// bind: a term is never derived under a bind.
impl<S, T, P> PartitionDeclaration for Path<OrderIndex<S, T>, P>
where
    S: OrderScheme,
    T: OrderValue,
    P: IntoPath,
{
}

/// The term under the key of the index. A null has no order term, so the
/// index writes no output for it.
impl<S, T> EncryptFold for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type StagedPlaintext = OrderStaged;
    type Sink<'s> = OrderSink<S, T>;

    /// The sink of the index alone takes a null. A query refuses the null
    /// later, in [`derive_term`](IndexDeclaration::derive_term).
    fn sink(&self) -> OrderSink<S, T> {
        OrderSink {
            scheme: self.scheme,
            takes_null: true,
            declared: PhantomData,
        }
    }

    /// The walk has refused every value that the index refuses. So the
    /// context is the one check left, and it comes before any key is
    /// requested.
    fn fold_encrypt<'a, K>(
        self,
        staged: Self::StagedPlaintext,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let output_key = self.spec().output_key();
        // A null has no order term, so the store writes none.
        self.derive_term_or_none(staged, cipher, &outer)
            .map(move |term| {
                term.map_or_else(outputs::nothing, |term| {
                    outputs::term(output_key, term.into())
                })
            })
    }
}

/// An order index over `T` takes a value of `T`, or a reference to one
/// ([`OrderValueOf`]).
impl<S, T, V> Encrypts<V> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
    V: OrderValueOf<T>,
{
    fn stage(&self, value: V) -> Result<OrderStaged, StageError> {
        stage_any_shape(self, value)
    }
}

/// The term is the term type of the scheme over `T`. Its bytes are the
/// bytes of the term that the older index of the same scheme derives.
impl<S, T> IndexDeclaration for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type Term = S::Term<T>;
    type OutputTerm<NULLNESS: Nullness> = NULLNESS::Item<S::Term<T>>;

    /// The sink refuses a null when `PLAINTEXT` is never null.
    fn sink_for<PLAINTEXT: StatedKind>(&self) -> OrderSink<S, T> {
        OrderSink {
            scheme: self.scheme,
            takes_null: PLAINTEXT::NULLABLE,
            declared: PhantomData,
        }
    }

    fn spec(&self) -> IndexSpec {
        self.scheme.spec()
    }

    #[cfg(all(feature = "dynamic", feature = "test-support"))]
    fn to_dynamic_index(&self) -> Option<DynamicIndex> {
        DynamicIndex::order(&self.scheme.spec(), T::KIND)
    }

    /// As [`fold_encrypt`](EncryptFold::fold_encrypt), but a query of a
    /// null is refused with [`TermError::NoOrderTerm`]. No query takes a
    /// null: a query of an order index takes no `Option`.
    fn derive_term<'a, K>(
        self,
        staged: OrderStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, S::Term<T>, K>
    where
        K: 'static,
    {
        self.derive_term_or_none(staged, cipher, outer)
            .try_map(|term| term.ok_or_else(|| TermError::NoOrderTerm.into()))
    }

    /// The item of a value to store. Under a plaintext that can be null, a
    /// null gives `None`. No key is requested for it. Under a plaintext
    /// that is never null, the sink has refused the null already. A null
    /// there is refused with [`TermError::NoOrderTerm`].
    fn derive_output_term<'a, NULLNESS, K>(
        self,
        staged: OrderStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, NULLNESS::Item<S::Term<T>>, K>
    where
        NULLNESS: Nullness,
        K: 'static,
    {
        self.derive_term_or_none(staged, cipher, outer)
            .try_map(|term| NULLNESS::item(term).ok_or_else(|| TermError::NoOrderTerm.into()))
    }
}

impl<S, T> OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    /// The term of what the walk staged, or `None` for a null. No key is
    /// requested for a null.
    fn derive_term_or_none<'a, K>(
        self,
        staged: OrderStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Option<S::Term<T>>, K>
    where
        K: 'static,
    {
        match (staged.0, outer.checked_term()) {
            (Some(encoding), Ok(context)) => {
                // The view of the call shows the term's context beside the
                // context of the ciphertext that it is stored with.
                let stored = outer.ciphertext().unwrap_or_else(|| context.clone());
                let prf_context = context.clone().into_prf_context();
                cipher
                    .term(move |prf| self.scheme.derive::<T>(prf, &encoding, prf_context))
                    .under_context(context, stored)
                    .map(Some)
            }
            (None, Ok(_)) => Pending::ready(cipher, Ok(None)),
            (_, Err(error)) => Pending::failed(cipher, error),
        }
    }
}

impl<S, T> PrivateTrait<IndexPlaintextOf<Unstated>> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
}

/// An order index over `T` states `T` when nothing is stated.
impl<S, T> IndexPlaintext<Unstated> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type Plaintext = T;
}

impl<S, T> PrivateTrait<IndexPlaintextOf<T>> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
}

/// An order index over `T` takes a stated `T`.
impl<S, T> IndexPlaintext<T> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type Plaintext = T;
}

impl<S, T> PrivateTrait<IndexPlaintextOf<Option<T>>> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
}

/// An order index over `T` takes a stated `Option<T>`.
impl<S, T> IndexPlaintext<Option<T>> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type Plaintext = Option<T>;
}

/// Each type that an order index over `T` has an impl of [`IndexPlaintext`]
/// for.
#[cfg(feature = "dynamic")]
impl<S, T> IndexStatedPlaintext for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    fn plaintext_with(stated: StatedPlaintext) -> Option<StatedPlaintext> {
        plaintext_of_type_with::<Self, Unstated>(stated)
            .or_else(|| plaintext_of_type_with::<Self, T>(stated))
            .or_else(|| plaintext_of_type_with::<Self, Option<T>>(stated))
    }
}

/// An order index over `T` takes a value of `T`, or a reference to one,
/// under every plaintext. Under a plaintext of `Option<T>`, it takes an
/// `Option` of such a value too ([`OrderValueOf`]).
impl<S, T, VALUE, PLAINTEXT> TakesValue<VALUE, PLAINTEXT> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
    PLAINTEXT: AsValueKind,
    VALUE: OrderValueOf<T, PLAINTEXT::Null>,
{
}

impl<S, T, VALUE, PLAINTEXT> PrivateTrait<TakesValueOf<(VALUE, PLAINTEXT)>> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
    PLAINTEXT: AsValueKind,
    VALUE: OrderValueOf<T, PLAINTEXT::Null>,
{
}

/// An order index answers `op::Eq` when its scheme over `T` does: the
/// type `AnswersEq` of the scheme. An order index over every type except
/// text answers it. An order index over text does not: its terms fold case
/// and accents.
impl<S, T> OperatorAnswer<Eq> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type Answer = S::AnswersEq<T>;
}

/// An order index answers each other operator as its scheme does: the five
/// ordering operators, and not `op::Matches`.
macro_rules! answers_as_its_scheme {
    ($($op:ident),+) => {$(
        impl<S, T> OperatorAnswer<$op> for OrderIndex<S, T>
        where
            S: OrderScheme,
        {
            type Answer = <S as OperatorAnswer<$op>>::Answer;
        }
    )+};
}
answers_as_its_scheme!(Lt, Lte, Gt, Gte, Between, Matches);

/// The answer of an order index over `T` to `op::Eq`, from what equal
/// order encodings of its target mean ([`EncodingEquality`]).
type EqualityAnswerOf<T> =
    <<<T as Orderable>::Target as EncodingEquality>::Equality as EqualityAnswer>::Answer;

/// The answer to `op::Eq` of an order index whose equal encodings mean
/// `Self` ([`EncodingEquality`]).
///
/// The module of the trait is private, so only this crate implements it.
pub trait EqualityAnswer {
    /// [`Yes`] or [`No`].
    type Answer: Answer;
}

/// Two equal terms mean two equal values, so the index answers `op::Eq`.
impl EqualityAnswer for Exact {
    type Answer = Yes;
}

/// The order encoding of a float, a timestamp, or a decimal is the bytes
/// of its equality encoding. So two values tie here exactly when they tie
/// in the equality index, such as `-0.0` and `0.0`, or `1.0` and `1.00`.
/// Two equal terms mean what two equal equality terms mean, and the index
/// answers `op::Eq`.
impl EqualityAnswer for Normalized {
    type Answer = Yes;
}

/// The terms of text fold case and accents. So `"École"` and `"ecole"`
/// have one term, and the index does not answer `op::Eq`.
impl EqualityAnswer for Folded {
    type Answer = No;
}

/// The term of an order index of a declaration is the term of its
/// scheme. A query of the declaration names the term through this impl.
impl<S, T> Index<T> for OrderIndex<S, T>
where
    S: OrderScheme + Index<T>,
    T: OrderValue,
{
    type Term = <S as Index<T>>::Term;

    fn spec(&self) -> IndexSpec {
        Index::<T>::spec(&self.scheme)
    }

    fn operation<'s, K: 'static, M: WipeSource<'s, T>>(
        &self,
    ) -> Encryption<'s, T, Self::Term, K, CallerContext, M>
    where
        T: 's,
    {
        self.scheme.operation()
    }

    fn query_operation<'s, K: 'static, M: WipeSource<'s, T>>(
        &self,
    ) -> Encryption<'s, T, Self::Term, K, CallerContext, M>
    where
        T: 's,
    {
        self.scheme.query_operation()
    }
}

/// An order index answers each ordering as its scheme does, with the same
/// query and the same refusals.
macro_rules! supports_as_its_scheme {
    ($($op:ident: $input:ty),+) => {$(
        impl<S, T> Supports<$op, $input> for OrderIndex<S, T>
        where
            S: OrderScheme + Index<T> + Supports<$op, $input>,
            T: OrderValue,
        {
            type Query = <S as Supports<$op, $input>>::Query;
            type Verifier = <S as Supports<$op, $input>>::Verifier;

            fn prepare(&self, input: &$input) -> Result<Self::Verifier, Error> {
                Supports::<$op, $input>::prepare(&self.scheme, input)
            }

            fn check_label(&self, label: &Label, extended: bool) -> Result<(), Error> {
                Supports::<$op, $input>::check_label(&self.scheme, label, extended)
            }

            fn query(
                verifier: Self::Verifier,
                terms: <$input as Input<<$op as Operator>::Arity>>::Terms<Self::Term>,
                token: QueryToken,
            ) -> Self::Query {
                <S as Supports<$op, $input>>::query(verifier, terms, token)
            }
        }
    )+};
}
supports_as_its_scheme!(Lt: T, Lte: T, Gt: T, Gte: T, Between: (T, T));

/// An order index whose answer to `op::Eq` is [`Yes`] answers it with the
/// term of the value, as it answers `op::Lt`. The query refuses what the
/// query of `op::Lt` refuses: text too long for block ORE, say.
///
/// The schemes themselves answer `op::Eq` with `No`, so a field reference
/// over an order term has no query of `op::Eq`.
impl<S, T> Supports<Eq, T> for OrderIndex<S, T>
where
    S: OrderScheme + Index<T> + Supports<Lt, T, Verifier = ()>,
    T: OrderValue,
    <S as Index<T>>::Term: QueryTerm,
    Self: OperatorAnswer<Eq, Answer = Yes>,
{
    type Query = <S as Index<T>>::Term;
    type Verifier = ();

    fn prepare(&self, value: &T) -> Result<(), Error> {
        Supports::<Lt, T>::prepare(&self.scheme, value)
    }

    fn query((): (), term: Self::Term, _: QueryToken) -> Self::Query {
        term
    }
}

/// A query of an order index over `T` takes a value of `T`, or a
/// reference to one ([`QueryValueOf`]). The query stores the value as a
/// `T`. The order index answers the query itself, with the term of its
/// scheme.
///
/// The ciphertext of the index states `T` or `Option<T>`, or states no
/// plaintext, as [`IndexPlaintext`] says. So `T` is the type that the
/// ciphertext states. `PLAINTEXT` adds nothing to check.
impl<S, T, V, PLAINTEXT> TakesQuery<V, PLAINTEXT> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
    V: QueryValueOf<T>,
{
    type Value = T;
    type Via = Self;

    fn via(&self) -> &Self {
        self
    }

    fn into_value(value: V) -> T {
        value.into_declared()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::traits::StageError;
    use crate::error::refusal;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{EmptyError, Encrypt, Error, StackCipher};

    // A declaration that can run has a component in its context, so no
    // public call reaches a context with none. The tests call the step
    // itself.

    /// The term of `value` through `index`, derived under `outer`.
    async fn derive<I>(
        cipher: &StackCipher<FakeDataKeySource>,
        index: I,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<Vec<u8>, Error>
    where
        I: IndexDeclaration<StagedPlaintext = OrderStaged>,
    {
        let staged = value
            .visit(index.sink().checked())
            .map_err(|refused| Error::from(StageError::of(refused)))?;
        index
            .derive_term(staged, &cipher.default_keyset(), &outer)
            .await
            .map(Into::into)
    }

    /// The item of `value` in the terms of a typed output, through `index`,
    /// in a declaration whose plaintext is `P`, derived under `outer`.
    async fn derive_output<P, I>(
        cipher: &StackCipher<FakeDataKeySource>,
        index: I,
        value: impl Encrypt,
        outer: OuterContext,
    ) -> Result<I::OutputTerm<P::Null>, Error>
    where
        P: AsValueKind<Null: Nullness>,
        I: IndexDeclaration<StagedPlaintext = OrderStaged>,
    {
        let staged = value
            .visit(index.sink_for::<P>().checked())
            .map_err(|refused| Error::from(StageError::of(refused)))?;
        index
            .derive_output_term::<P::Null, _>(staged, &cipher.default_keyset(), &outer)
            .await
    }

    /// Whether `result` is the refusal of a context with no component.
    fn has_no_component<T>(result: &Result<T, Error>) -> bool {
        matches!(result, Err(Error::Other(error)) if error.is::<EmptyError>())
    }

    mod given_a_context_with_no_component {
        use super::*;

        #[tokio::test]
        async fn refuses_a_value_through_each_index() {
            let cipher = cipher().await;

            let ore = derive(&cipher, ore::<u32>(), 36u32, OuterContext::empty()).await;
            let ope = derive(&cipher, ope::<u32>(), 36u32, OuterContext::empty()).await;
            let block = derive(&cipher, ore_block::<u32>(), 36u32, OuterContext::empty()).await;

            for refused in [ore, ope, block] {
                assert!(
                    has_no_component(&refused),
                    "a term with no context should be refused, got: {refused:?}"
                );
            }
        }

        #[tokio::test]
        async fn refuses_a_null_for_its_context_first() {
            let cipher = cipher().await;

            let refused = derive(&cipher, ore::<u32>(), None::<u32>, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_text_too_long_for_block_ore_before_its_context() {
            let cipher = cipher().await;

            let refused = derive(
                &cipher,
                ore_block::<String>(),
                "a".repeat(2000),
                OuterContext::empty(),
            )
            .await;

            assert!(
                matches!(
                    refused,
                    Err(Error::Input(ref refusal)) if matches!(
                        **refusal,
                        refusal::Error::IndexRefused { cause: TermError::OreBlockTooLong, .. }
                    )
                ),
                "the walk should refuse the text before the context is checked, got: {refused:?}"
            );
        }
    }

    mod given_a_null {
        use super::*;

        #[tokio::test]
        async fn derives_no_term_for_a_query() {
            let cipher = cipher().await;

            let refused = derive(&cipher, ope::<u32>(), None::<u32>, with_paths(["users"])).await;

            assert!(
                matches!(refused, Err(Error::Term(TermError::NoOrderTerm))),
                "a null has no order term, got: {refused:?}"
            );
        }

        /// Under a plaintext that can be null, a typed output has `None`
        /// for a null, through each scheme. The tree of the null has no
        /// order term either.
        #[tokio::test]
        async fn derives_no_output_term_under_a_plaintext_that_can_be_null() {
            let cipher = cipher().await;
            let users = || with_paths(["users"]);

            let ore =
                derive_output::<Option<u32>, _>(&cipher, ore::<u32>(), None::<u32>, users()).await;
            let ope =
                derive_output::<Option<u32>, _>(&cipher, ope::<u32>(), None::<u32>, users()).await;
            let block =
                derive_output::<Option<u32>, _>(&cipher, ore_block::<u32>(), None::<u32>, users())
                    .await;

            assert!(
                matches!(ore, Ok(None)),
                "a null should have no ORE term, got: {ore:?}"
            );
            assert!(
                matches!(ope, Ok(None)),
                "a null should have no OPE term, got: {ope:?}"
            );
            assert!(
                matches!(block, Ok(None)),
                "a null should have no block ORE term, got: {block:?}"
            );
        }

        /// A host walks its null as the scalar `(None, Physical::Null)`.
        /// Under a plaintext that can be null, each scheme stages it as a
        /// null, with no order term. Under a plaintext that is never null,
        /// each refuses it.
        #[test]
        fn treats_a_null_that_a_host_walks_as_a_null() {
            fn host_null<S: OrderScheme>(
                index: OrderIndex<S, u32>,
            ) -> (Result<Option<OrderPlaintext>, WalkError>, bool) {
                let taken = index
                    .sink_for::<Option<u32>>()
                    .scalar(None, Physical::Null)
                    .map(|staged| staged.0);
                let refused = index
                    .sink_for::<u32>()
                    .scalar(None, Physical::Null)
                    .is_err();
                (taken, refused)
            }

            for (scheme, (taken, refused)) in [
                ("ORE", host_null(ore::<u32>())),
                ("OPE", host_null(ope::<u32>())),
                ("block ORE", host_null(ore_block::<u32>())),
            ] {
                assert!(
                    matches!(taken, Ok(None)),
                    "{scheme} should stage a null that a host walks as a null"
                );
                assert!(
                    refused,
                    "{scheme} under a plaintext that is never null should take no null that a host walks"
                );
            }
        }

        /// Under a plaintext that is never null, the sink refuses a null
        /// before any key request.
        #[test]
        fn refuses_a_null_under_a_plaintext_that_is_never_null() {
            let refusals = [
                None::<u32>
                    .visit(ore::<u32>().sink_for::<u32>().checked())
                    .err(),
                None::<u32>
                    .visit(ope::<u32>().sink_for::<u32>().checked())
                    .err(),
                None::<u32>
                    .visit(ore_block::<u32>().sink_for::<u32>().checked())
                    .err(),
            ];

            for refused in refusals {
                let reason = match refused {
                    Some(recipher_aead::EncryptError::Shape(refusal)) => Some(refusal.reason()),
                    _ => None,
                };
                assert_eq!(
                    reason,
                    Some(recipher_aead::Unencryptable::WrongType),
                    "a plaintext that is never null should take no null"
                );
            }
        }

        #[tokio::test]
        async fn refuses_a_null_for_its_context_first_in_a_typed_output() {
            let cipher = cipher().await;

            let refused = derive_output::<Option<u32>, _>(
                &cipher,
                ore::<u32>(),
                None::<u32>,
                OuterContext::empty(),
            )
            .await;

            assert!(
                has_no_component(&refused),
                "a null should be refused for its context, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn writes_no_output() {
            let cipher = cipher().await;
            let staged = None::<u32>
                .visit(ore::<u32>().sink().checked())
                .expect("the walk should take the null");

            let outputs = ore::<u32>()
                .fold_encrypt(staged, &cipher.default_keyset(), with_paths(["users"]))
                .await;

            assert!(
                matches!(&outputs, Ok(crate::CipherText::Map(nodes)) if nodes.is_empty()),
                "a null should have no order term, got: {outputs:?}"
            );
        }
    }

    mod given_a_value {
        use super::*;

        /// The item of a value in a typed output is the term that a query
        /// of the same value derives.
        #[tokio::test]
        async fn derives_the_output_term_of_a_query() {
            let cipher = cipher().await;
            let users = || with_paths(["users"]);

            let ore_term = derive_output::<u32, _>(&cipher, ore::<u32>(), 36u32, users()).await;
            let ope_term =
                derive_output::<Option<u32>, _>(&cipher, ope::<u32>(), 36u32, users()).await;

            assert_eq!(
                ore_term
                    .expect("a value should have an ORE term")
                    .to_bytes(),
                derive(&cipher, ore::<u32>(), 36u32, users())
                    .await
                    .expect("a query term"),
                "under a plaintext that is never null, the item should be the ORE term of a query"
            );
            assert_eq!(
                ope_term
                    .expect("a value should have an OPE term")
                    .map(Vec::from),
                Some(
                    derive(&cipher, ope::<u32>(), 36u32, users())
                        .await
                        .expect("a query term")
                ),
                "under a plaintext that can be null, the item should be `Some` of the OPE term of a query"
            );
        }
    }

    /// Compiles only if the type does not implement the trait. If it did,
    /// `refused` would come from two impls. The compiler could not choose
    /// one of them.
    macro_rules! assert_not_impl {
        ($ty:ty: $trait:path) => {
            const _: fn() = || {
                trait Ambiguous<A> {
                    fn refused() {}
                }
                impl<T: ?Sized> Ambiguous<()> for T {}
                struct Implemented;
                impl<T: ?Sized + $trait> Ambiguous<Implemented> for T {}
                let _ = <$ty as Ambiguous<_>>::refused;
            };
        };
    }

    // No ordering compares bytes, so no order index takes them. This is
    // true in every build, whatever features of vitaminc-ore another crate
    // turns on.
    assert_not_impl!(Vec<u8>: OrderValue);
    // A uuid is `Orderable` when another crate turns on the `uuid` feature
    // of vitaminc-ore, as `--workspace --all-features` does. It is still
    // not a value of an order index.
    #[cfg(feature = "uuid")]
    assert_not_impl!(crate::value::Uuid: OrderValue);

    /// The answer of an order index to `op::Eq`, for each declared type
    /// and each scheme. The answer is a type: this test names it.
    #[test]
    fn answers_eq_for_every_type_except_text_under_each_scheme() {
        fn answer<S: OrderScheme, T: OrderValue>(_: OrderIndex<S, T>) -> &'static str
        where
            OrderIndex<S, T>: OperatorAnswer<crate::op::Eq>,
        {
            std::any::type_name::<<OrderIndex<S, T> as OperatorAnswer<crate::op::Eq>>::Answer>()
        }
        let yes = std::any::type_name::<Yes>();
        let no = std::any::type_name::<No>();

        for answered in [
            answer(ore::<i16>()),
            answer(ope::<u16>()),
            answer(ore_block::<i32>()),
            answer(ore::<u32>()),
            answer(ope::<i64>()),
            answer(ore_block::<u64>()),
            answer(ore::<i128>()),
            answer(ope::<u128>()),
            answer(ore::<f64>()),
            answer(ope::<f32>()),
            answer(ore_block::<f64>()),
        ] {
            assert_eq!(
                answered, yes,
                "an order index of an integer or a float answers `op::Eq`"
            );
        }
        for answered in [
            answer(ore::<String>()),
            answer(ope::<String>()),
            answer(ore_block::<String>()),
        ] {
            assert_eq!(
                answered, no,
                "an order index of text does not answer `op::Eq`"
            );
        }
        #[cfg(feature = "jiff")]
        {
            assert_eq!(answer(ore::<crate::value::Date>()), yes, "a date");
            assert_eq!(
                answer(ore_block::<crate::value::Timestamp>()),
                yes,
                "a timestamp"
            );
        }
        #[cfg(feature = "rust_decimal")]
        assert_eq!(answer(ope::<crate::value::Decimal>()), yes, "a decimal");
    }

    mod given_a_scalar_of_another_type {
        use super::*;
        use crate::error::refusal::Reason;

        /// The reason of `refused`, when it refuses an input.
        fn reason(refused: &Result<Vec<u8>, Error>) -> Option<Reason> {
            match refused {
                Err(Error::Input(refusal)) => refusal.reason(),
                _ => None,
            }
        }

        #[tokio::test]
        async fn refuses_each_kind_that_is_not_the_declared_type() {
            let cipher = cipher().await;

            let refusals = [
                derive(&cipher, ore::<u32>(), true, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), vec![1u8, 2], with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), 1.5f64, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), "7", with_paths(["users"])).await,
                derive(&cipher, ore::<f64>(), 7u32, with_paths(["users"])).await,
                derive(&cipher, ore::<String>(), 7u32, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), -1i32, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), u64::MAX, with_paths(["users"])).await,
            ];

            for refused in refusals {
                assert_eq!(
                    reason(&refused),
                    Some(Reason::FieldType),
                    "a value that is not a `u32` should be refused, got: {refused:?}"
                );
            }
        }

        #[tokio::test]
        async fn converts_an_integer_that_fits_to_the_declared_width() {
            let cipher = cipher().await;
            let declared = derive(&cipher, ore::<u32>(), 34u32, with_paths(["users"]))
                .await
                .expect("`34u32` should have a term");

            for converted in [
                derive(&cipher, ore::<u32>(), 34i8, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), 34u16, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), 34i64, with_paths(["users"])).await,
                derive(&cipher, ore::<u32>(), 34u128, with_paths(["users"])).await,
            ] {
                let converted = converted.expect("34 of any width should have a term");
                assert_eq!(
                    converted, declared,
                    "34 of any width should have the term of `34u32`"
                );
            }
        }
    }
}
