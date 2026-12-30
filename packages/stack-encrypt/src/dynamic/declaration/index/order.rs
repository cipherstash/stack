//! The order index of a dynamic ciphertext.
//!
//! The data names a [`ValueKind`], and the static order index has a Rust
//! type. [`with_order_type`] is the one place that turns the first into the
//! second. Everything else here is generic code over that type, which calls
//! the static [`OrderIndex`].

use recipher_aead::plaintext::{MaybeNull, NeverNull, ValueKind};

use super::staged::Walk;
use super::IndexError;
use crate::context::OuterContext;
use crate::dynamic::OrderTerms;
use crate::encrypt::adapters::{IndexDeclaration, IndexStatedPlaintext as _};
use crate::encrypt::operations::{order_value_types, wrong_type, OrderScheme, OrderStaged};
use crate::encrypt::{EncryptFold as _, OrderIndex, OrderValue, StatedPlaintext, WalkError};
use crate::error::refusal;
use crate::op::{operators_answered_by, Op};
use crate::target::Ore;
use crate::value::{Date, Decimal, Timestamp};
use crate::{KeysetCipher, Pending, StackCipherText};

/// The variant of [`OrderTerms`] for the terms of `VALUE`.
type Wrap<SCHEME, VALUE> = fn(<SCHEME as OrderScheme>::Term<VALUE>) -> OrderTerms<SCHEME>;

/// Something to do with the Rust type of an order index of `SCHEME`.
trait WithOrderType<SCHEME>
where
    SCHEME: OrderScheme,
{
    /// What it gives. It is one type for every `VALUE`.
    type Output;

    /// Does it for the order index over `VALUE`. `wrap` makes the term of
    /// that index an [`OrderTerms`].
    fn with<VALUE>(self, wrap: Wrap<SCHEME, VALUE>) -> Self::Output
    where
        VALUE: OrderValue;
}

/// Does `action` with the Rust type of `kind`. `None` for a kind that no
/// order index is over. The arms are written from [`order_value_types`], the
/// list that the impls of [`OrderValue`] are written from.
fn with_order_type<SCHEME, DO>(kind: ValueKind, action: DO) -> Option<DO::Output>
where
    SCHEME: OrderScheme,
    DO: WithOrderType<SCHEME>,
{
    /// Writes the match, with one arm for each type in the list.
    macro_rules! match_kind {
        ($($(#[$gate:meta])? $variant:ident: $value:ty),* $(,)?) => {
            match kind {
                $(ValueKind::$variant => action.with::<$value>(OrderTerms::$variant),)*
                _ => return None,
            }
        };
    }
    Some(order_value_types!(match_kind))
}

/// The kind of an order index whose name in the data is `name`.
///
/// # Errors
///
/// - [`IndexError::NotAKind`] when no kind has that name.
/// - [`IndexError::NotOrdered`] when no order index is over the kind.
pub(super) fn read_kind(name: String) -> Result<ValueKind, IndexError> {
    let kind = name.parse().map_err(|_| IndexError::NotAKind(name))?;
    if is_ordered(kind) {
        Ok(kind)
    } else {
        Err(IndexError::NotOrdered(kind))
    }
}

/// Whether an order index is over `kind`. Every scheme takes the same types.
pub(super) fn is_ordered(kind: ValueKind) -> bool {
    with_order_type::<Ore, _>(kind, Operators).is_some()
}

/// The operators that the order index of `SCHEME` over `kind` answers. A
/// kind that no order index is over answers none.
pub(super) fn operators<SCHEME>(kind: ValueKind) -> Vec<Op>
where
    SCHEME: OrderScheme,
{
    with_order_type::<SCHEME, _>(kind, Operators).unwrap_or_default()
}

/// The plaintext of a declaration of `stated` with the order index of
/// `SCHEME` over `kind` added. `None` when the index does not take `stated`,
/// and when no order index is over `kind`.
pub(super) fn plaintext_with<SCHEME>(
    kind: ValueKind,
    stated: StatedPlaintext,
) -> Option<StatedPlaintext>
where
    SCHEME: OrderScheme,
{
    with_order_type::<SCHEME, _>(kind, PlaintextWith(stated)).flatten()
}

/// What the walk staged for an order index of `SCHEME`, with that index.
pub(super) struct StagedOrder<SCHEME> {
    scheme: SCHEME,
    kind: ValueKind,
    nullable: bool,
    staged: OrderStaged,
}

impl<SCHEME> StagedOrder<SCHEME>
where
    SCHEME: OrderScheme,
{
    /// What the order index of `scheme` over `kind` stages for `walk`.
    ///
    /// # Errors
    ///
    /// The refusal of the sink. The sink refuses a null when the plaintext
    /// is not `nullable`. A kind that no order index is over takes no value.
    pub(super) fn of(
        scheme: SCHEME,
        kind: ValueKind,
        nullable: bool,
        walk: Walk<'_>,
    ) -> Result<Self, WalkError> {
        let stage = Stage {
            scheme,
            nullable,
            walk,
        };
        with_order_type(kind, stage)
            .unwrap_or_else(|| Err(wrong_type()))
            .map(|staged| Self {
                scheme,
                kind,
                nullable,
                staged,
            })
    }

    /// The outputs of the order index in a tree.
    pub(super) fn fold_encrypt<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        let (kind, staged) = (self.kind, self);
        pending(
            kind,
            cipher,
            Fold {
                staged,
                cipher,
                outer,
            },
        )
    }

    /// The term of the order index in a typed output. `None` for a null.
    pub(super) fn output_terms<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Option<OrderTerms<SCHEME>>, K>
    where
        K: 'static,
    {
        let (kind, staged) = (self.kind, self);
        pending(
            kind,
            cipher,
            OutputTerm {
                staged,
                cipher,
                outer,
            },
        )
    }
}

/// The pending call that `action` makes with the Rust type of `kind`.
///
/// A [`StagedOrder`] exists only for a kind that has an order index. So a
/// kind with none is a fault of this crate, and the call fails with
/// [`refusal::Error::Internal`].
fn pending<'a, SCHEME, DO, OUTPUT, K>(
    kind: ValueKind,
    cipher: &'a KeysetCipher<'_, K>,
    action: DO,
) -> Pending<'a, OUTPUT, K>
where
    SCHEME: OrderScheme,
    DO: WithOrderType<SCHEME, Output = Pending<'a, OUTPUT, K>>,
    OUTPUT: 'a,
    K: 'static,
{
    with_order_type(kind, action)
        .unwrap_or_else(|| Pending::failed(cipher, refusal::Error::Internal.into()))
}

/// Asks the order index for the operators that it answers.
struct Operators;

impl<SCHEME> WithOrderType<SCHEME> for Operators
where
    SCHEME: OrderScheme,
{
    type Output = Vec<Op>;

    fn with<VALUE>(self, _: Wrap<SCHEME, VALUE>) -> Vec<Op>
    where
        VALUE: OrderValue,
    {
        operators_answered_by::<OrderIndex<SCHEME, VALUE>>()
    }
}

/// Asks the order index whether it takes a stated plaintext.
struct PlaintextWith(StatedPlaintext);

impl<SCHEME> WithOrderType<SCHEME> for PlaintextWith
where
    SCHEME: OrderScheme,
{
    type Output = Option<StatedPlaintext>;

    fn with<VALUE>(self, _: Wrap<SCHEME, VALUE>) -> Option<StatedPlaintext>
    where
        VALUE: OrderValue,
    {
        OrderIndex::<SCHEME, VALUE>::plaintext_with(self.0)
    }
}

/// Gives a value to the sink of the order index. The sink is the one that
/// the index has in a static declaration of `VALUE`, or of `Option<VALUE>`
/// when the plaintext is `nullable`.
struct Stage<'v, SCHEME> {
    scheme: SCHEME,
    nullable: bool,
    walk: Walk<'v>,
}

impl<SCHEME> WithOrderType<SCHEME> for Stage<'_, SCHEME>
where
    SCHEME: OrderScheme,
{
    type Output = Result<OrderStaged, WalkError>;

    fn with<VALUE>(self, _: Wrap<SCHEME, VALUE>) -> Result<OrderStaged, WalkError>
    where
        VALUE: OrderValue,
    {
        let index = OrderIndex::<SCHEME, VALUE>::new(self.scheme);
        if self.nullable {
            self.walk.into_sink(index.sink_for::<Option<VALUE>>())
        } else {
            self.walk.into_sink(index.sink_for::<VALUE>())
        }
    }
}

/// Folds what the order index staged into its outputs in a tree.
struct Fold<'a, 'c, SCHEME, K> {
    staged: StagedOrder<SCHEME>,
    cipher: &'a KeysetCipher<'c, K>,
    outer: OuterContext,
}

impl<'a, SCHEME, K> WithOrderType<SCHEME> for Fold<'a, '_, SCHEME, K>
where
    SCHEME: OrderScheme,
    K: 'static,
{
    type Output = Pending<'a, StackCipherText, K>;

    fn with<VALUE>(self, _: Wrap<SCHEME, VALUE>) -> Self::Output
    where
        VALUE: OrderValue,
    {
        let StagedOrder { scheme, staged, .. } = self.staged;
        OrderIndex::<SCHEME, VALUE>::new(scheme).fold_encrypt(staged, self.cipher, self.outer)
    }
}

/// Derives the term of what the order index staged, for a typed output.
struct OutputTerm<'a, 'c, 'o, SCHEME, K> {
    staged: StagedOrder<SCHEME>,
    cipher: &'a KeysetCipher<'c, K>,
    outer: &'o OuterContext,
}

impl<'a, SCHEME, K> WithOrderType<SCHEME> for OutputTerm<'a, '_, '_, SCHEME, K>
where
    SCHEME: OrderScheme,
    K: 'static,
{
    type Output = Pending<'a, Option<OrderTerms<SCHEME>>, K>;

    fn with<VALUE>(self, wrap: Wrap<SCHEME, VALUE>) -> Self::Output
    where
        VALUE: OrderValue,
    {
        let StagedOrder {
            scheme,
            nullable,
            staged,
            ..
        } = self.staged;
        let index = OrderIndex::<SCHEME, VALUE>::new(scheme);
        term_or_none(index, staged, nullable, self.cipher, self.outer)
            .map(move |term| term.map(wrap))
    }
}

/// The item of `index` in a typed output, as a static declaration derives
/// it. Under a plaintext that is `nullable`, the item of a null is `None`.
/// Under any other plaintext, the item is always a term.
pub(super) fn term_or_none<'a, INDEX, TERM, K>(
    index: INDEX,
    staged: INDEX::StagedPlaintext,
    nullable: bool,
    cipher: &'a KeysetCipher<'_, K>,
    outer: &OuterContext,
) -> Pending<'a, Option<TERM>, K>
where
    INDEX: IndexDeclaration<OutputTerm<NeverNull> = TERM>,
    INDEX: IndexDeclaration<OutputTerm<MaybeNull> = Option<TERM>>,
    TERM: 'a,
    K: 'static,
{
    if nullable {
        index.derive_output_term::<MaybeNull, K>(staged, cipher, outer)
    } else {
        index
            .derive_output_term::<NeverNull, K>(staged, cipher, outer)
            .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::plaintext::AsValueKind;

    use super::*;
    use crate::encrypt::adapters::{Takes, TakesNot as _};
    use crate::encrypt::StatedKind;
    use crate::target::{Ope, OreBlock};

    fn each_ordered_kind() -> impl Iterator<Item = ValueKind> {
        ValueKind::ALL.into_iter().filter(|kind| is_ordered(*kind))
    }

    mod given_the_name_of_a_kind {
        use super::*;

        #[test]
        fn is_refused_for_these_kinds_alone() {
            let refused: Vec<&str> = ValueKind::ALL
                .into_iter()
                .map(ValueKind::name)
                .filter(|name| read_kind((*name).to_owned()).is_err())
                .collect();

            assert_eq!(
                refused,
                ["bool", "int8", "uint8", "bytes", "array", "object", "uuid", "json"],
                "each other kind should have an order index"
            );
        }

        #[test]
        fn is_read_as_the_kind_of_that_name() {
            for kind in each_ordered_kind() {
                assert_eq!(
                    read_kind(kind.name().to_owned()),
                    Ok(kind),
                    "`{kind}` should read back as its kind"
                );
            }
        }

        #[test]
        fn refuses_a_name_that_is_not_a_kind() {
            assert_eq!(
                read_kind("u32".to_owned()),
                Err(IndexError::NotAKind("u32".to_owned())),
                "the name of a Rust type should be refused"
            );
        }

        #[test]
        fn refuses_a_kind_that_no_order_index_is_over() {
            assert_eq!(
                read_kind("bool".to_owned()),
                Err(IndexError::NotOrdered(ValueKind::Bool)),
                "a boolean has no order index"
            );
        }
    }

    mod given_a_kind {
        use super::*;

        /// Gives the kind of the Rust type.
        struct KindOf;

        impl<SCHEME> WithOrderType<SCHEME> for KindOf
        where
            SCHEME: OrderScheme,
        {
            type Output = ValueKind;

            fn with<VALUE>(self, _: Wrap<SCHEME, VALUE>) -> ValueKind
            where
                VALUE: OrderValue,
            {
                VALUE::KIND
            }
        }

        #[test]
        fn is_turned_into_the_type_of_that_kind() {
            for kind in ValueKind::ALL {
                assert_eq!(
                    with_order_type::<Ore, _>(kind, KindOf),
                    is_ordered(kind).then_some(kind),
                    "`{kind}` should be its own Rust type, or none"
                );
            }
        }

        /// An `OrderValue` that is not in the list would compile on the
        /// static side alone. This test finds one among the other types
        /// that have a kind. A `u8` names no kind, so it cannot be one.
        #[test]
        fn has_an_order_index_exactly_when_the_compiler_has_one() {
            macro_rules! assert_agrees {
                ($($value:ty),* $(,)?) => {$(
                    assert_eq!(
                        is_ordered(<$value as AsValueKind>::KIND),
                        <Takes<OrderIndex<Ore, $value>, $value>>::ANSWER,
                        "`{}` should have an order index in the data exactly when it compiles",
                        stringify!($value),
                    );
                )*};
            }

            assert_agrees!(bool, i8, Vec<u8>);
            #[cfg(feature = "uuid")]
            assert_agrees!(crate::value::Uuid);
        }
    }

    mod given_a_kind_that_no_order_index_is_over {
        use super::*;
        use crate::tests::cipher;

        #[test]
        fn answers_no_operator_and_takes_no_plaintext() {
            let stated = StatedPlaintext::of::<bool>();

            assert_eq!(operators::<Ore>(ValueKind::Bool), [], "no operator");
            assert_eq!(
                plaintext_with::<Ore>(ValueKind::Bool, stated),
                None,
                "no plaintext should be taken, not even its own"
            );
        }

        #[test]
        fn stages_no_value() {
            let staged = StagedOrder::of(Ore, ValueKind::Bool, true, Walk::Null);

            assert!(staged.is_err(), "even a null should be refused");
        }

        #[tokio::test]
        async fn fails_the_call_as_a_fault_of_this_crate() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let staged = || StagedOrder {
                kind: ValueKind::Bool,
                ..StagedOrder::of(Ore, ValueKind::UInt32, true, Walk::Null)
                    .unwrap_or_else(|_| panic!("a null should be staged"))
            };

            let tree = staged().fold_encrypt(&keyset, OuterContext::empty()).await;
            let term = staged().output_terms(&keyset, &OuterContext::empty()).await;

            let internal = crate::Error::from(refusal::Error::Internal).to_string();
            assert_eq!(
                tree.err().map(|error| error.to_string()),
                Some(internal.clone()),
                "a tree should not be written"
            );
            assert_eq!(
                term.err().map(|error| error.to_string()),
                Some(internal),
                "a term should not be derived"
            );
        }
    }

    /// Checks an order index over `$kind` against each plaintext, as `$plaintext`
    /// and as an `Option` of it, under each scheme.
    macro_rules! assert_takes_what_the_compiler_takes {
        ($kind:ident: $value:ty, [$($plaintext:ty),* $(,)?]) => {$(
            assert_takes_what_the_compiler_takes!(@one $kind, $value, $plaintext);
            assert_takes_what_the_compiler_takes!(@one $kind, $value, Option<$plaintext>);
        )*};
        (@one $kind:ident, $value:ty, $plaintext:ty) => {
            let stated = StatedPlaintext::of::<$plaintext>();
            let compiler = <Takes<OrderIndex<Ore, $value>, $plaintext>>::ANSWER;
            for (scheme, answer) in [
                ("ore", plaintext_with::<Ore>(ValueKind::$kind, stated)),
                ("ope", plaintext_with::<Ope>(ValueKind::$kind, stated)),
                ("ore_block", plaintext_with::<OreBlock>(ValueKind::$kind, stated)),
            ] {
                assert_eq!(
                    answer,
                    compiler.then_some(stated),
                    "`{scheme}` over `{}` should take `{}` exactly when it compiles",
                    stringify!($value),
                    stringify!($plaintext),
                );
            }
        };
    }

    macro_rules! each_order_kind {
        ($($(#[$gate:meta])? $variant:ident: $value:ty),* $(,)?) => {$(
            assert_takes_what_the_compiler_takes!(
                $variant: $value,
                [
                    bool, i8, i16, u16, i32, u32, i64, u64, i128, u128, f32, f64, String,
                    Vec<u8>, Date, Timestamp, Decimal
                ]
            );
        )*};
    }

    mod given_a_stated_plaintext {
        use super::*;

        #[test]
        #[allow(clippy::too_many_lines, reason = "the macro writes each pair")]
        fn takes_exactly_what_compiles_on_a_static_declaration() {
            order_value_types!(each_order_kind);
        }

        #[test]
        fn states_its_own_type_where_none_is_stated() {
            fn unstated() -> StatedPlaintext {
                StatedPlaintext::of::<crate::encrypt::Unstated>()
            }
            fn of<T>() -> Option<StatedPlaintext>
            where
                T: StatedKind,
            {
                Some(StatedPlaintext::of::<T>())
            }

            assert_eq!(
                plaintext_with::<Ore>(ValueKind::UInt32, unstated()),
                of::<u32>(),
                "ORE over `uint32` should state a `u32` that is never null"
            );
            assert_eq!(
                plaintext_with::<OreBlock>(ValueKind::String, unstated()),
                of::<String>(),
                "block ORE over `string` should state a `String` that is never null"
            );
        }
    }

    mod given_the_operators_of_an_order_index {
        use super::*;

        #[test]
        fn answers_eq_for_each_kind_but_text() {
            for kind in each_ordered_kind() {
                for operators in [
                    operators::<Ore>(kind),
                    operators::<Ope>(kind),
                    operators::<OreBlock>(kind),
                ] {
                    assert_eq!(
                        operators.contains(&Op::Eq),
                        kind != ValueKind::String,
                        "only an order index over text should not answer `eq`, for {kind:?}"
                    );
                    assert!(
                        operators.contains(&Op::Between) && !operators.contains(&Op::Matches),
                        "an order index should answer the orderings alone, for {kind:?}"
                    );
                }
            }
        }
    }
}
