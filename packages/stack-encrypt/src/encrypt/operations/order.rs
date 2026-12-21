//! The order indexes as declarations: [`ore()`], [`ope()`], and
//! [`ore_block()`].

use std::marker::PhantomData;

use recipher_aead::plaintext::{
    Checked, FixedType, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull, TakesScalar,
};
use recipher_aead::EncryptRef;
use recipher_normalize::{Normalize as _, NormalizeError};
use vitaminc_ore::{Order, OrderPlaintext};
use zeroize::Zeroize;

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::operations::not_a_scalar;
use crate::encrypt::operations::query::{QueryOf, TakesQuery};
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling, WalkError,
};
use crate::error::refusal::{self, Reason};
use crate::index::{ore_block_takes, target_of, TermError};
use crate::op::{Between, Eq, Gt, Gte, Lt, Lte, Matches, Operator, OperatorAnswer};
use crate::target::{IndexSpec, Ope, Ore, OreBlock};
use crate::{
    ContextPiece, EmptyError, Encrypt, Error, KeysetCipher, Orderable, Pending, StackCipherText,
};

/// Derive the ORE term of a value of the type `T`: the order index [`Ore`],
/// as a declaration.
///
/// The type parameter is the type of the value, and the caller names it:
/// `ore::<u32>()`. The term is the one that
/// [`OreTerm`](crate::index::OreTerm) describes, for that type. The index
/// answers `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`. It
/// does not answer `op::Eq`. The docs of [`Ore`] say what the term is.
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
/// not check the value. The index converts each scalar to `T`, as a record
/// plan converts a value to the type of its field. A scalar that does not
/// convert is refused with
/// [`Reason::FieldType`], before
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
    fn new(scheme: S) -> Self {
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

/// The scheme of an order index: what it refuses of an order encoding,
/// and the term that it derives from one.
///
/// Each of the three order indexes implements this trait. The rest of an
/// order index is the same for the three, so it is written once, for any
/// `S` with this trait.
///
/// A scheme says which operators it answers ([`OperatorAnswer`]). An order
/// index answers the same.
///
/// The module of the trait is private, so only this crate implements it.
pub trait OrderScheme:
    Copy
    + OperatorAnswer<Eq>
    + OperatorAnswer<Lt>
    + OperatorAnswer<Lte>
    + OperatorAnswer<Gt>
    + OperatorAnswer<Gte>
    + OperatorAnswer<Between>
    + OperatorAnswer<Matches>
    + 'static
{
    /// The scheme as data. Its [`output_key`](IndexSpec::output_key) is the output key of
    /// the term: `ore`, `ope`, or `ore_block`.
    fn spec() -> IndexSpec;

    /// Why the scheme refuses `encoding`, before any key is requested.
    fn refusal(encoding: &OrderPlaintext) -> Result<(), TermError>;

    /// The term of `encoding` under `context`, in its frozen encoding.
    fn term_under<'a, K>(
        cipher: &'a KeysetCipher<'_, K>,
        encoding: OrderPlaintext,
        context: ContextPiece<'static>,
    ) -> Pending<'a, Vec<u8>, K>;
}

/// A CLLW ORE term is defined for every encoding of an [`Orderable`] type.
impl OrderScheme for Ore {
    fn spec() -> IndexSpec {
        IndexSpec::Ore
    }

    fn refusal(_: &OrderPlaintext) -> Result<(), TermError> {
        Ok(())
    }

    fn term_under<'a, K>(
        cipher: &'a KeysetCipher<'_, K>,
        encoding: OrderPlaintext,
        context: ContextPiece<'static>,
    ) -> Pending<'a, Vec<u8>, K> {
        cipher.ore_term_under(encoding, context)
    }
}

/// As for [`Ore`].
impl OrderScheme for Ope {
    fn spec() -> IndexSpec {
        IndexSpec::Ope
    }

    fn refusal(_: &OrderPlaintext) -> Result<(), TermError> {
        Ok(())
    }

    fn term_under<'a, K>(
        cipher: &'a KeysetCipher<'_, K>,
        encoding: OrderPlaintext,
        context: ContextPiece<'static>,
    ) -> Pending<'a, Vec<u8>, K> {
        cipher.ope_term_under(encoding, context)
    }
}

/// Block ORE refuses text whose encoding is too long, or ends in NUL.
impl OrderScheme for OreBlock {
    fn spec() -> IndexSpec {
        IndexSpec::OreBlock
    }

    fn refusal(encoding: &OrderPlaintext) -> Result<(), TermError> {
        ore_block_takes(encoding)
    }

    fn term_under<'a, K>(
        cipher: &'a KeysetCipher<'_, K>,
        encoding: OrderPlaintext,
        context: ContextPiece<'static>,
    ) -> Pending<'a, Vec<u8>, K> {
        cipher.ore_block_term_under(encoding, context)
    }
}

/// What the walk stages for an order term.
///
/// Only the sink of an order term makes one.
pub struct OrderStaged(Encoding);

/// What the walk gave an order term.
enum Encoding {
    /// The order encoding of the one scalar, at the target of the declared
    /// type. Its bytes are wiped when it is dropped.
    Scalar(OrderPlaintext),
    /// A null. A null has no order term.
    Null,
    /// Why the index refused the value.
    Refused(Error),
}

impl OrderStaged {
    /// What the sink of the scheme `S` over the declared type `T` stages
    /// for one scalar: its encoding at the target of `T`.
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
    /// A scalar that does not convert is refused with
    /// [`Reason::FieldType`], the reason that a record plan gives. So is a
    /// scalar with no order, such as a boolean. A float is not converted to
    /// an integer, nor an integer to a float.
    ///
    /// The refusal does not stop the walk. It is kept, and the fold
    /// refuses the value with it before any key is requested.
    fn of_scalar<S: OrderScheme, T: OrderValue>(
        ty: Option<Logical>,
        value: Physical<'_>,
    ) -> Result<Self, WalkError> {
        match Order::new(target_of::<T>()).normalize(ty, value) {
            Ok(encoding) => Ok(Self::of_encoding::<S>(encoding)),
            Err(error) => Ok(Self(Encoding::Refused(Self::refusal(error)))),
        }
    }

    /// The refusal of a scalar that has no encoding at the declared
    /// target, for `error`.
    ///
    /// A scalar of another kind, one that does not fit the declared width,
    /// and one with no order are not of the declared type. Text with no
    /// normal form, or a value that its logical type does not admit, keeps
    /// the error of the normalizer.
    fn refusal(error: NormalizeError) -> Error {
        match error {
            NormalizeError::Mismatch | NormalizeError::OutOfRange | NormalizeError::NoDomain => {
                refusal::Error::bad_source(Reason::FieldType).into()
            }
            error => TermError::Normalize(error).into(),
        }
    }

    /// What the walk staged from the encoding of one scalar: the encoding,
    /// if the scheme `S` takes it.
    fn of_encoding<S: OrderScheme>(encoding: OrderPlaintext) -> Self {
        match S::refusal(&encoding) {
            Ok(()) => Self(Encoding::Scalar(encoding)),
            Err(refused) => Self(Encoding::Refused(refused.into())),
        }
    }

    /// The order encoding of the scalar, or `None` for a null.
    ///
    /// # Errors
    ///
    /// Why the index refused the value.
    fn into_encoding(self) -> Result<Option<OrderPlaintext>, Error> {
        match self.0 {
            Encoding::Scalar(encoding) => Ok(Some(encoding)),
            Encoding::Null => Ok(None),
            Encoding::Refused(refused) => Err(refused),
        }
    }
}

/// The sink of an order term of the scheme `S` over the declared type
/// `T`: one scalar, or a null. It returns the order encoding of the scalar
/// at the target of `T`.
///
/// A value that the index refuses does not stop the walk. The sink returns
/// the reason, and the fold refuses the value with it before any key is
/// requested. So the other sink of the walk, such as the sink of a
/// ciphertext, still gets the value.
pub struct OrderSink<S, T>(PhantomData<fn() -> (S, T)>);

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
            _ => OrderStaged::of_scalar::<S, T>(ty, value),
        }
    }
}

/// A null has no order term.
impl<S: OrderScheme, T: OrderValue> TakesNull for OrderSink<S, T> {
    fn null(self) -> Result<OrderStaged, WalkError> {
        Ok(OrderStaged(Encoding::Null))
    }

    fn typed_null(self, _: FixedType) -> Result<OrderStaged, WalkError> {
        Ok(OrderStaged(Encoding::Null))
    }
}

/// The term of what the walk staged for the order index `S`, under the
/// context of a term in `outer`. `None` for a null: a null has no order
/// term. No key is requested for a null.
///
/// The context is checked first, so a declaration is refused for its
/// context whatever its value. A value that the index refuses is refused
/// next. Every refusal comes before any key is requested.
fn order_term<'a, S, K>(
    staged: OrderStaged,
    cipher: &'a KeysetCipher<'_, K>,
    outer: &OuterContext,
) -> Pending<'a, Option<Vec<u8>>, K>
where
    S: OrderScheme,
    K: 'static,
{
    outer
        .check()
        // The paths and the partitions. A bind is never in it.
        .and_then(|()| {
            outer
                .term()
                .ok_or_else(|| Error::Other(Box::new(EmptyError)))
        })
        .and_then(|context| staged.into_encoding().map(|encoding| (encoding, context)))
        .map(|(encoding, context)| match encoding {
            Some(encoding) => {
                // The view of the call shows the term's context beside the
                // context of the ciphertext that it is stored with.
                let stored = outer.ciphertext().unwrap_or_else(|| context.clone());
                S::term_under(cipher, encoding, context.clone())
                    .under_context(context, stored)
                    .map(Some)
            }
            None => Pending::ready(cipher, Ok(None)),
        })
        .unwrap_or_else(|error| Pending::failed(cipher, error))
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
    note = "a null has no order term: name the type of a present value. A field of a record takes a null, and the index writes no term for it"
)]
pub trait OrderValue:
    Orderable<Target: StagedTarget> + EncryptRef + Zeroize + Sized + 'static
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

/// Each type in the list is an [`OrderValue`]. The compiler checks the
/// bounds of the trait for each one. Its target is a [`StagedTarget`]. The
/// type has [`Zeroize`].
///
/// The list is written out, and not a blanket impl over [`Orderable`]. For
/// a blanket impl, the compiler gives the message of a bound of the impl,
/// such as `Orderable`, and not the message of this trait.
macro_rules! order_values {
    ($($value:ty),+ $(,)?) => {$(
        impl OrderValue for $value {
            type Declared = $value;
        }
    )+};
}
order_values!(i16, u16, i32, u32, i64, u64, i128, u128, f32, f64, String);
#[cfg(feature = "jiff")]
order_values!(crate::value::Date, crate::value::Timestamp);
#[cfg(feature = "rust_decimal")]
order_values!(crate::value::Decimal);

/// A value that an order index over `T` takes: a `T`, or a reference to
/// one. An order index over `String` takes a `&str` too.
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
    note = "an integer literal with no suffix, such as `65`, takes the type of the order index"
)]
pub trait OrderValueOf<T>: Encrypt + PrivateTrait<T> {}

// Each impl of `PrivateTrait<T>` is for the type of an impl of
// `OrderValueOf<T>`. The parameter is the declared type, so an impl here
// gives a type nothing that another trait takes.
impl<T> PrivateTrait<T> for T where T: OrderValue {}

impl<T> PrivateTrait<T> for &T where T: OrderValue {}

impl PrivateTrait<String> for &str {}

#[diagnostic::do_not_recommend]
impl<T> OrderValueOf<T> for T where T: OrderValue {}

#[diagnostic::do_not_recommend]
impl<'a, T> OrderValueOf<T> for &'a T
where
    T: OrderValue,
    &'a T: Encrypt,
{
}

impl OrderValueOf<String> for &str {}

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

/// The order target of a declared type ([`OrderValue`]). The sink stages
/// each scalar at one of these targets.
///
/// `Bytes` and `Uuid` are not in the list. The date and timestamp targets
/// need the `jiff` feature of this crate. The decimal target needs its
/// `rust_decimal` feature.
///
/// The module of the trait is private, so only this crate implements it.
pub trait StagedTarget: vitaminc_ore::StaticTarget {}

/// Each target in the list implements [`StagedTarget`].
macro_rules! staged_targets {
    ($($target:ident),+ $(,)?) => {$(
        impl StagedTarget for vitaminc_ore::target::$target {}
    )+};
}
staged_targets!(I16, U16, I32, U32, I64, U64, I128, U128, F64, Text);
#[cfg(feature = "jiff")]
staged_targets!(Date, Timestamp);
#[cfg(feature = "rust_decimal")]
staged_targets!(Decimal);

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

    fn sink(&self) -> OrderSink<S, T> {
        OrderSink(PhantomData)
    }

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
        order_term::<S, K>(staged, cipher, &outer).map(move |term| match term {
            Some(term) => outputs::term(output_key, term),
            None => outputs::nothing(),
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

/// The term is its frozen encoding: the bytes of the term that the older
/// index of the same scheme derives.
impl<S, T> IndexDeclaration for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
{
    type Term = Vec<u8>;

    fn spec(&self) -> IndexSpec {
        S::spec()
    }

    fn derive_term<'a, K>(
        self,
        staged: OrderStaged,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Vec<u8>, K>
    where
        K: 'static,
    {
        order_term_of_a_value::<S, K>(staged, cipher, outer)
    }
}

/// An order index answers what its scheme answers: the five ordering
/// operators.
impl<S, T, Op> OperatorAnswer<Op> for OrderIndex<S, T>
where
    S: OperatorAnswer<Op>,
    Op: Operator,
{
    type Answer = S::Answer;
}

/// A query of an order index over `T` takes a value of `T`, or a
/// reference to one ([`QueryValueOf`]). The query stores the value as a
/// `T`. The scheme answers the query.
impl<S, T, V> TakesQuery<V> for OrderIndex<S, T>
where
    S: OrderScheme,
    T: OrderValue,
    V: QueryValueOf<T>,
{
    type Value = T;
    type Via = S;

    fn via(&self) -> &S {
        &self.scheme
    }

    fn into_value(value: V) -> T {
        value.into_declared()
    }
}

/// The order term of what the walk staged, for a query or a term alone. A
/// null has no order term, so a null is refused here with
/// [`TermError::NoOrderTerm`]. No query takes a null: an order index takes
/// no `Option`.
fn order_term_of_a_value<'a, S, K>(
    staged: OrderStaged,
    cipher: &'a KeysetCipher<'_, K>,
    outer: &OuterContext,
) -> Pending<'a, Vec<u8>, K>
where
    S: OrderScheme,
    K: 'static,
{
    order_term::<S, K>(staged, cipher, outer)
        .try_map(|term| term.ok_or_else(|| TermError::NoOrderTerm.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::FakeDataKeySource;
    use crate::tests::{cipher, with_paths};
    use crate::{Encrypt, StackCipher};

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
        I: IndexDeclaration<Term = Vec<u8>, StagedPlaintext = OrderStaged>,
    {
        let staged = value
            .visit(index.sink().checked())
            .expect("the walk should take the value");
        index
            .derive_term(staged, &cipher.default_keyset(), &outer)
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
        async fn refuses_a_bool_for_its_context_first() {
            let cipher = cipher().await;

            let refused = derive(&cipher, ore::<u32>(), true, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "the context should be checked before the value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_text_too_long_for_block_ore_for_its_context_first() {
            let cipher = cipher().await;

            let refused = derive(
                &cipher,
                ore_block::<String>(),
                "a".repeat(2000),
                OuterContext::empty(),
            )
            .await;

            assert!(
                has_no_component(&refused),
                "the context should be checked before the text, got: {refused:?}"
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

    // The walk stages no scalar at these targets, so no order index takes
    // a value of them. This is true in every build, whatever features of
    // vitaminc-ore another crate turns on.
    assert_not_impl!(vitaminc_ore::target::Uuid: StagedTarget);
    assert_not_impl!(vitaminc_ore::target::Bytes: StagedTarget);
    // A uuid is `Orderable` when another crate turns on the `uuid` feature
    // of vitaminc-ore, as `--workspace --all-features` does. It is still
    // not a value of an order index.
    #[cfg(feature = "uuid")]
    assert_not_impl!(crate::value::Uuid: OrderValue);

    mod given_a_scalar_of_another_type {
        use super::*;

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
