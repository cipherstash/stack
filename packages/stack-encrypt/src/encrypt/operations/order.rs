//! The order indexes as declarations: [`ore()`], [`ope()`], and
//! [`ore_block()`].

use std::marker::PhantomData;

use recipher_aead::plaintext::{
    Checked, FixedType, Float, Int, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull,
    TakesScalar,
};
use recipher_aead::EncryptRef;
use recipher_normalize::Terms;
use vitaminc_ore::{Order, OrderPlaintext, OrderTarget};

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::adapters::IndexDeclaration;
use crate::encrypt::operations::not_a_scalar;
use crate::encrypt::traits::{stage_any_shape, StageError};
use crate::encrypt::{
    outputs, Declaration, EncryptFold, Encrypts, PartitionDeclaration, Path, PathDeclaration,
    PathLabelling, WalkError,
};
use crate::index::{ore_block_takes, target_of, TermError};
use crate::target::{IndexSpec, Ope, Ore, OreBlock};
use crate::{ContextPiece, EmptyError, Error, KeysetCipher, Orderable, Pending, StackCipherText};

/// Derive the ORE term of the value: the order index [`Ore`], as a
/// declaration.
///
/// The term is the one that [`OreTerm`](crate::index::OreTerm) describes,
/// for the type of the value. The index answers `op::Lt`, `op::Lte`,
/// `op::Gt`, `op::Gte`, and `op::Between`. It does not answer `op::Eq`. The
/// docs of [`Ore`] say what the term is.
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
/// let age = ciphertext().index(ore()).path(segment!("age"));
/// # let _ = age;
/// ```
///
/// Alone, with a path, it is a declaration that writes the term only. The
/// term equals the term that the same context stores beside a ciphertext.
///
/// The value has an [`Orderable`] type: an integer of at least 16 bits, a
/// float, text, a date, a timestamp, or a decimal. The value can be a
/// reference, such as a `&str`, and the index reads it in place. The
/// compiler refuses a value of another type, such as a `bool`, an `i8`,
/// bytes, a uuid, or an `Option`. It refuses a uuid even in a build where
/// a uuid is `Orderable`.
///
/// The compiler does not check the value of a field of a record, or of an
/// element of a sequence. There the index takes one scalar of a kind that
/// an `Orderable` type gives, or a null. A null has no order term, so the
/// index writes no term for it. A scalar of another kind is refused with
/// [`TermError::NoOrderTerm`], before any key is requested.
///
/// The term of a value depends on the type of the value: a `u32` and an
/// `i32` of the same number have different terms. So a query of the
/// index takes a value of the type that the stored value has.
pub fn ore() -> Ore {
    Ore
}

/// Derive the OPE term of the value: the order index [`Ope`], as a
/// declaration.
///
/// The term is the one that [`OpeTerm`](crate::index::OpeTerm) describes,
/// for the type of the value. The index answers the operators that
/// [`ore()`] answers. The docs of [`Ope`] say what the term is.
///
/// The term is written under the key `ope`, the key of [`IndexSpec::Ope`].
/// The context of the term and the values that the index takes are as for
/// [`ore()`].
///
/// ```
/// use stack_encrypt::encrypt::{ciphertext, ope, Declaration as _};
/// use stack_encrypt::segment;
///
/// let age = ciphertext().index(ope()).path(segment!("age"));
/// # let _ = age;
/// ```
pub fn ope() -> Ope {
    Ope
}

/// Derive the block ORE term of the value: the order index [`OreBlock`],
/// as a declaration.
///
/// The term is the one that [`OreBlockTerm`](crate::index::OreBlockTerm)
/// describes, for the type of the value. The index answers the operators
/// that [`ore()`] answers. The docs of [`OreBlock`] say what the term is.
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
/// let age = ciphertext().index(ore_block()).path(segment!("age"));
/// # let _ = age;
/// ```
pub fn ore_block() -> OreBlock {
    OreBlock
}

/// The scheme of an order index: what it refuses of an order encoding,
/// and the term that it derives from one.
///
/// Each of the three order indexes implements this trait. The rest of an
/// order index is the same for the three, so it is written once, for any
/// `S` with this trait.
trait OrderScheme: Copy {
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
    /// The order encoding of the one scalar, at the target of the type that
    /// the scalar comes from. Its bytes are wiped when it is dropped.
    Scalar(OrderPlaintext),
    /// A null. A null has no order term.
    Null,
    /// Why the index refused the value.
    Refused(TermError),
}

impl OrderStaged {
    /// What the sink of the scheme `S` stages for one scalar.
    ///
    /// The index's own refusal does not stop the walk. It is kept, and the
    /// fold refuses the value with it. Any other error stops the walk.
    fn of_scalar<S: OrderScheme>(
        ty: Option<Logical>,
        value: Physical<'_>,
    ) -> Result<Self, WalkError> {
        let Some(target) = Self::target(ty, &value) else {
            return Ok(Self(Encoding::Refused(TermError::NoOrderTerm)));
        };
        let mut terms = Vec::new();
        match Terms::by(Order::new(target), &mut terms).scalar(ty, value) {
            Ok(()) => Ok(Self::of_terms::<S>(terms)),
            Err(error) => TermError::of_normalize(&error)
                .map(|refused| Self(Encoding::Refused(refused)))
                .ok_or(error),
        }
    }

    /// The order target of one scalar: the target of the [`Orderable`]
    /// type that the walk of the scalar comes from. A `u32` walks as a
    /// `u32`, and a date as a date. So a value has the term that the older
    /// index derives for its type. The `dynamic` path names the same type
    /// for each scalar.
    ///
    /// `None` for a scalar that no `Orderable` type gives: a boolean, an
    /// 8-bit integer, bytes, or a logical type such as a uuid.
    fn target(ty: Option<Logical>, value: &Physical<'_>) -> Option<OrderTarget> {
        match ty {
            None => {}
            #[cfg(feature = "jiff")]
            Some(Logical::Date) => return Some(target_of::<crate::value::Date>()),
            #[cfg(feature = "jiff")]
            Some(Logical::Timestamp(_)) => return Some(target_of::<crate::value::Timestamp>()),
            #[cfg(feature = "rust_decimal")]
            Some(Logical::Decimal { .. }) => return Some(target_of::<crate::value::Decimal>()),
            Some(_) => return None,
        }
        Some(match value {
            Physical::Int(Int::I16(_)) => target_of::<i16>(),
            Physical::Int(Int::I32(_)) => target_of::<i32>(),
            Physical::Int(Int::I64(_)) => target_of::<i64>(),
            Physical::Int(Int::I128(_)) => target_of::<i128>(),
            Physical::Int(Int::U16(_)) => target_of::<u16>(),
            Physical::Int(Int::U32(_)) => target_of::<u32>(),
            Physical::Int(Int::U64(_)) => target_of::<u64>(),
            Physical::Int(Int::U128(_)) => target_of::<u128>(),
            Physical::Float(Float::F32(_)) => target_of::<f32>(),
            Physical::Float(Float::F64(_)) => target_of::<f64>(),
            Physical::Text(_) => target_of::<String>(),
            _ => return None,
        })
    }

    /// What the walk staged from the order terms of one scalar: its one
    /// encoding at the root, if the scheme `S` takes it.
    fn of_terms<S: OrderScheme>(mut terms: Vec<recipher_normalize::Term<OrderPlaintext>>) -> Self {
        match (terms.pop(), terms.is_empty()) {
            (Some(term), true) if term.path.steps().is_empty() => {
                match S::refusal(&term.normalized) {
                    Ok(()) => Self(Encoding::Scalar(term.normalized)),
                    Err(refused) => Self(Encoding::Refused(refused)),
                }
            }
            _ => Self(Encoding::Refused(TermError::NoOrderTerm)),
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
            Encoding::Refused(refused) => Err(refused.into()),
        }
    }
}

/// The sink of an order term of the scheme `S`: one scalar, or a null. It
/// returns the order encoding of the scalar.
///
/// A value that the index refuses does not stop the walk. The sink returns
/// the reason, and the fold refuses the value with it before any key is
/// requested. So the other sink of the walk, such as the sink of a
/// ciphertext, still gets the value.
pub struct OrderSink<S>(PhantomData<fn() -> S>);

/// An order term takes a scalar or a null. `checked()` returns a sink that
/// refuses every other shape when the code runs, as the sink of a
/// ciphertext does.
impl<S: OrderScheme> Sink for OrderSink<S> {
    type Ok = OrderStaged;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

/// A host walks its null as the scalar `(None, Physical::Null)`. That
/// means what a call to `null()` means. So it has no order term either.
impl<S: OrderScheme> TakesScalar for OrderSink<S> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<OrderStaged, WalkError> {
        match (ty, value) {
            (None, Physical::Null) => self.null(),
            _ => OrderStaged::of_scalar::<S>(ty, value),
        }
    }
}

/// A null has no order term.
impl<S: OrderScheme> TakesNull for OrderSink<S> {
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

/// A value that an order index takes: one value of an [`Orderable`] type
/// whose target a declaration derives a term for ([`StagedTarget`]).
///
/// The older index of the same scheme ([`Index`](crate::target::Index))
/// takes every `Orderable` type. A declaration does not. A uuid is
/// `Orderable` when another crate in the build turns on the `uuid` feature
/// of vitaminc-ore. It is still not an `OrderValue`, so an order index over
/// a uuid does not compile in any build.
///
/// The value can be a reference that is not `'static`, such as the
/// `&str` of a local `String`. The index reads the value in place.
///
/// The text of the trait is the compiler's message for another type, such
/// as a `bool`, an `i8`, bytes, a uuid, or an `Option`. Only this crate
/// implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "an order index does not take a `{Self}`",
    label = "this value has no order term",
    note = "an order index takes one value of an `Orderable` type: an integer of 16 bits or wider, a float, text, `value::Date`, `value::Timestamp`, or `value::Decimal`",
    note = "a boolean and an 8-bit integer have too few values for an order term, and no ordering compares bytes or a uuid",
    note = "a null has no order term, so the index takes no `Option` here. A field of a record takes a null, and the index writes no term for it"
)]
pub trait OrderValue: Orderable + EncryptRef {}

// The compiler reports the trait's own message, and does not go on to
// `Orderable`, whose text is about the scheme.
#[diagnostic::do_not_recommend]
impl<V> OrderValue for V
where
    V: Orderable + EncryptRef,
    V::Target: StagedTarget,
{
}

/// An order target that [`OrderStaged::target`] gives a scalar. The walk
/// stages a scalar at one of these targets, and refuses every other.
///
/// `Bytes` and `Uuid` are not in the list. As in `OrderStaged::target`,
/// the date and timestamp targets need the `jiff` feature of this crate.
/// The decimal target needs its `rust_decimal` feature.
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

/// Each order index is a declaration of its own, with the same impls. The
/// scheme is the only part that differs ([`OrderScheme`]).
macro_rules! order_index {
    ($($index:ident),+ $(,)?) => {$(
        impl PrivateTrait for $index {}

        /// An index has no context of its own, and takes no value from the
        /// caller.
        impl Declaration for $index {
            type GivenPartitions = ();
            type GivenBinds = ();
        }

        /// A term alone takes a path, as a ciphertext does.
        impl PathDeclaration for $index {}

        /// The first segment of a path can be a label, or not.
        impl<Segment> PathLabelling<Segment> for $index {}

        /// A term alone takes a partition after its path. A term alone
        /// takes no bind: a term is never derived under a bind.
        impl<P> PartitionDeclaration for Path<$index, P> where P: IntoPath {}

        /// The term under the key of the index. A null has no order term,
        /// so the index writes no output for it.
        impl EncryptFold for $index {
            type StagedPlaintext = OrderStaged;
            type Sink<'s> = OrderSink<$index>;

            fn sink(&self) -> OrderSink<$index> {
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
                order_term::<$index, K>(staged, cipher, &outer).map(move |term| match term {
                    Some(term) => outputs::term(output_key, term),
                    None => outputs::nothing(),
                })
            }
        }

        /// An order index takes one value that it orders ([`OrderValue`]).
        impl<V> Encrypts<V> for $index
        where
            V: OrderValue,
        {
            fn stage(&self, value: V) -> Result<OrderStaged, StageError> {
                stage_any_shape(self, value)
            }
        }
    )+};
}
order_index!(Ore, Ope, OreBlock);

// The impls of `IndexDeclaration` are not in the macro. The compiler
// shows where each impl is when a value is not an index.

/// The term is its frozen encoding: the bytes of the ORE term that the
/// older index derives.
impl IndexDeclaration for Ore {
    type Term = Vec<u8>;

    fn spec(&self) -> IndexSpec {
        IndexSpec::Ore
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
        order_term_of_a_value::<Self, K>(staged, cipher, outer)
    }
}

/// The term is its frozen encoding: the bytes of the OPE term that the
/// older index derives.
impl IndexDeclaration for Ope {
    type Term = Vec<u8>;

    fn spec(&self) -> IndexSpec {
        IndexSpec::Ope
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
        order_term_of_a_value::<Self, K>(staged, cipher, outer)
    }
}

/// The term is its frozen encoding: the bytes of the block ORE term that
/// the older index derives.
impl IndexDeclaration for OreBlock {
    type Term = Vec<u8>;

    fn spec(&self) -> IndexSpec {
        IndexSpec::OreBlock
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
        order_term_of_a_value::<Self, K>(staged, cipher, outer)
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

            let ore = derive(&cipher, ore(), 36u32, OuterContext::empty()).await;
            let ope = derive(&cipher, ope(), 36u32, OuterContext::empty()).await;
            let block = derive(&cipher, ore_block(), 36u32, OuterContext::empty()).await;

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

            let refused = derive(&cipher, ore(), None::<u32>, OuterContext::empty()).await;

            assert!(
                has_no_component(&refused),
                "a declaration should be refused for its context whatever its value, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn refuses_a_bool_for_its_context_first() {
            let cipher = cipher().await;

            let refused = derive(&cipher, ore(), true, OuterContext::empty()).await;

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
                ore_block(),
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

            let refused = derive(&cipher, ope(), None::<u32>, with_paths(["users"])).await;

            assert!(
                matches!(refused, Err(Error::Term(TermError::NoOrderTerm))),
                "a null has no order term, got: {refused:?}"
            );
        }

        #[tokio::test]
        async fn writes_no_output() {
            let cipher = cipher().await;
            let staged = None::<u32>
                .visit(ore().sink().checked())
                .expect("the walk should take the null");

            let outputs = ore()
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

    mod given_a_scalar_of_a_kind_that_has_no_order_term {
        use super::*;

        #[tokio::test]
        async fn refuses_each_kind() {
            let cipher = cipher().await;

            let refusals = [
                derive(&cipher, ore(), true, with_paths(["users"])).await,
                derive(&cipher, ore(), 7i8, with_paths(["users"])).await,
                derive(&cipher, ore(), vec![1u8, 2], with_paths(["users"])).await,
            ];

            for refused in refusals {
                assert!(
                    matches!(refused, Err(Error::Term(TermError::NoOrderTerm))),
                    "a scalar of this kind has no order term, got: {refused:?}"
                );
            }
        }
    }
}
