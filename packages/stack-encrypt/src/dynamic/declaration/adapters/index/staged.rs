//! What a dynamic ciphertext stages for its indexes, and the term of each:
//! [`IndexSinks`] and [`StagedIndexes`].

use recipher_aead::plaintext::{
    Checked, FixedType, Logical, Physical, ScalarOrNullOnly, Sink, TakesNull, TakesScalar,
};

use super::order::{term_or_none, StagedOrder};
use super::{DynamicIndex, StatedIndex};
use crate::context::OuterContext;
use crate::dynamic::DynamicTerm;
use crate::encrypt::adapters::IndexDeclaration as _;
use crate::encrypt::operations::{not_a_scalar, EqualityStaged};
use crate::encrypt::{EncryptFold as _, WalkError};
use crate::index::matching::{FixedMatchIndex, MatchStaged};
use crate::target::{Equality, Ope, Ore, OreBlock};
use crate::{KeysetCipher, Pending, StackCipherText};

/// One call of a walk to a sink of a scalar or a null. It borrows the value
/// from the walk, so every index is given the same value.
#[derive(Clone, Copy)]
pub(super) enum Walk<'v> {
    /// The call `scalar`.
    Scalar(Option<Logical>, Physical<'v>),
    /// The call `json_text`.
    JsonText(&'v str),
    /// The call `null`.
    Null,
    /// The call `typed_null`.
    TypedNull(FixedType),
}

impl Walk<'_> {
    /// Makes this call on `sink`.
    pub(super) fn into_sink<SINK>(self, sink: SINK) -> Result<SINK::Ok, SINK::Error>
    where
        SINK: TakesScalar + TakesNull,
    {
        match self {
            Self::Scalar(ty, value) => sink.scalar(ty, value),
            Self::JsonText(text) => sink.json_text(text),
            Self::Null => sink.null(),
            Self::TypedNull(ty) => sink.typed_null(ty),
        }
    }
}

/// The sinks of the indexes of a dynamic ciphertext, as one sink. It gives
/// the value to the sink of each index, in the order of the data.
///
/// A static declaration has the sink of each index in its type. The indexes
/// of the data are known only when the code runs, so this sink has a list
/// of them. The sink of each index is the one that it has in a static
/// declaration of the same plaintext. The first refusal stops the walk.
pub struct IndexSinks<'s>(&'s [StatedIndex]);

impl<'s> IndexSinks<'s> {
    /// The sinks of `indexes`.
    pub(super) fn of(indexes: &'s [StatedIndex]) -> Self {
        Self(indexes)
    }

    /// What each index stages for `walk`.
    fn stage(self, walk: Walk<'_>) -> Result<StagedIndexes, WalkError> {
        self.0
            .iter()
            .map(|stated| StagedIndex::of(stated, walk))
            .collect::<Result<_, _>>()
            .map(StagedIndexes)
    }
}

/// Each index takes a scalar or a null. `checked()` returns a sink that
/// refuses every other shape when the code runs, as the sink of each static
/// index does.
impl Sink for IndexSinks<'_> {
    type Ok = StagedIndexes;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOrNullOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| not_a_scalar())
    }
}

impl TakesScalar for IndexSinks<'_> {
    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<StagedIndexes, WalkError> {
        self.stage(Walk::Scalar(ty, value))
    }

    fn json_text(self, text: &str) -> Result<StagedIndexes, WalkError> {
        self.stage(Walk::JsonText(text))
    }
}

impl TakesNull for IndexSinks<'_> {
    fn null(self) -> Result<StagedIndexes, WalkError> {
        self.stage(Walk::Null)
    }

    fn typed_null(self, ty: FixedType) -> Result<StagedIndexes, WalkError> {
        self.stage(Walk::TypedNull(ty))
    }
}

/// What the walk staged for each index of a dynamic ciphertext, in the
/// order of the data.
///
/// Only [`IndexSinks`] makes one. The value that each index staged is wiped
/// when it is dropped, as the static index wipes it.
pub struct StagedIndexes(Vec<StagedIndex>);

impl StagedIndexes {
    /// The outputs of each index in a tree, in the order of the data.
    ///
    /// `outer` is the context of the ciphertext beside the indexes, as each
    /// index of a static declaration is given it.
    pub(in crate::dynamic::declaration) fn fold_encrypt<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Vec<StackCipherText>, K>
    where
        K: 'static,
    {
        let outputs = self
            .0
            .into_iter()
            .map(|staged| staged.fold_encrypt(cipher, outer.clone()))
            .collect();
        Pending::all(cipher, outputs)
    }

    /// The term of each index in a typed output, in the order of the data.
    /// A null has no order term and no match terms, so those indexes have no
    /// term in the list for it.
    ///
    /// `outer` is as for [`fold_encrypt`](Self::fold_encrypt).
    pub(in crate::dynamic::declaration) fn output_terms<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Vec<DynamicTerm>, K>
    where
        K: 'static,
    {
        let terms = self
            .0
            .into_iter()
            .map(|staged| staged.output_term(cipher, outer))
            .collect();
        Pending::all(cipher, terms).map(|terms| terms.into_iter().flatten().collect())
    }
}

/// What the walk staged for one index, with that index.
enum StagedIndex {
    Equality(EqualityStaged),
    Matching {
        index: FixedMatchIndex,
        nullable: bool,
        staged: MatchStaged,
    },
    Ore(StagedOrder<Ore>),
    Ope(StagedOrder<Ope>),
    OreBlock(StagedOrder<OreBlock>),
}

impl StagedIndex {
    /// What the static index that `stated` names stages for `walk`.
    fn of(stated: &StatedIndex, walk: Walk<'_>) -> Result<Self, WalkError> {
        let nullable = stated.plaintext.is_nullable();
        match &stated.index {
            DynamicIndex::Equality => walk.into_sink(Equality.sink()).map(Self::Equality),
            DynamicIndex::Matching(index) => {
                let index = index.clone();
                let sink = if nullable {
                    index.sink_for::<Option<String>>()
                } else {
                    index.sink_for::<String>()
                };
                walk.into_sink(sink).map(|staged| Self::Matching {
                    index,
                    nullable,
                    staged,
                })
            }
            DynamicIndex::Ore(kind) => StagedOrder::of(Ore, *kind, nullable, walk).map(Self::Ore),
            DynamicIndex::Ope(kind) => StagedOrder::of(Ope, *kind, nullable, walk).map(Self::Ope),
            DynamicIndex::OreBlock(kind) => {
                StagedOrder::of(OreBlock, *kind, nullable, walk).map(Self::OreBlock)
            }
        }
    }

    /// The outputs of the static index in a tree.
    fn fold_encrypt<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        match self {
            Self::Equality(staged) => Equality.fold_encrypt(staged, cipher, outer),
            Self::Matching { index, staged, .. } => index.fold_encrypt(staged, cipher, outer),
            Self::Ore(order) => order.fold_encrypt(cipher, outer),
            Self::Ope(order) => order.fold_encrypt(cipher, outer),
            Self::OreBlock(order) => order.fold_encrypt(cipher, outer),
        }
    }

    /// The term of the static index in a typed output, as its kind of
    /// [`DynamicTerm`].
    fn output_term<'a, K>(
        self,
        cipher: &'a KeysetCipher<'_, K>,
        outer: &OuterContext,
    ) -> Pending<'a, Option<DynamicTerm>, K>
    where
        K: 'static,
    {
        match self {
            Self::Equality(staged) => Equality
                .derive_term(staged, cipher, outer)
                .map(|term| Some(DynamicTerm::Equality(term))),
            Self::Matching {
                index,
                nullable,
                staged,
            } => term_or_none(index, staged, nullable, cipher, outer)
                .map(|terms| terms.map(DynamicTerm::Match)),
            Self::Ore(order) => order
                .output_terms(cipher, outer)
                .map(|terms| terms.map(DynamicTerm::Ore)),
            Self::Ope(order) => order
                .output_terms(cipher, outer)
                .map(|terms| terms.map(DynamicTerm::Ope)),
            Self::OreBlock(order) => order
                .output_terms(cipher, outer)
                .map(|terms| terms.map(DynamicTerm::OreBlock)),
        }
    }
}

#[cfg(test)]
mod tests {
    use recipher_aead::{Encrypt, EncryptError, Unencryptable};
    use serde_json::json;

    use super::*;
    use crate::dynamic::declaration::adapters::index::DynamicIndexes;
    use crate::dynamic::OrderTerms;
    use crate::encrypt::{equality, ore, StatedKind, StatedPlaintext};
    use crate::tests::{cipher, with_paths};

    /// The indexes `data` of a ciphertext of `PLAINTEXT`.
    fn indexes<PLAINTEXT>(data: serde_json::Value) -> DynamicIndexes
    where
        PLAINTEXT: StatedKind,
    {
        let indexes = serde_json::from_value(data).expect("each index is read");
        DynamicIndexes::new(StatedPlaintext::of::<PLAINTEXT>(), indexes)
            .expect("the list follows the rules")
    }

    /// What the sinks of `indexes` stage for `value`, or the reason of the
    /// refusal.
    fn stage(
        indexes: &DynamicIndexes,
        value: impl Encrypt,
    ) -> Result<StagedIndexes, Option<Unencryptable>> {
        value
            .visit(indexes.sinks().checked())
            .map_err(|refused| match refused {
                EncryptError::Shape(refusal) => Some(refusal.reason()),
                _ => None,
            })
    }

    mod given_a_value {
        use super::*;

        #[tokio::test]
        async fn derives_the_term_of_each_static_index_in_order() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let outer = with_paths(["age"]);
            let staged = stage(
                &indexes::<String>(json!([{ "ore": "string" }, "equality"])),
                "Ada",
            )
            .unwrap_or_else(|refused| panic!("the value should be staged, got: {refused:?}"));
            let ore_staged = "Ada"
                .visit(ore::<String>().sink().checked())
                .unwrap_or_else(|_| panic!("the ORE index should stage the value"));
            let equality_staged = "Ada"
                .visit(equality().sink().checked())
                .unwrap_or_else(|_| panic!("the equality index should stage the value"));

            let terms = staged
                .output_terms(&keyset, &outer)
                .await
                .expect("the terms should be derived");
            let ore_term = ore::<String>()
                .derive_term(ore_staged, &keyset, &outer)
                .await
                .expect("an ORE term");
            let equality_term = equality()
                .derive_term(equality_staged, &keyset, &outer)
                .await
                .expect("an equality term");

            match &terms[..] {
                [DynamicTerm::Ore(OrderTerms::String(first)), DynamicTerm::Equality(second)] => {
                    assert_eq!(
                        (first.as_bytes(), second.as_bytes()),
                        (ore_term.as_bytes(), equality_term.as_bytes()),
                        "each term should be the term of the static index"
                    );
                }
                other => panic!("expected an ORE term, then an equality term, got: {other:?}"),
            }
        }

        #[test]
        fn refuses_a_scalar_that_one_index_does_not_take() {
            let refused = stage(&indexes::<String>(json!(["equality", "matching"])), 7u32);

            assert_eq!(
                refused.err(),
                Some(Some(Unencryptable::WrongType)),
                "the match index should refuse a number"
            );
        }

        #[test]
        fn refuses_a_sequence_as_not_a_scalar() {
            let refused = stage(&indexes::<String>(json!(["equality"])), vec!["Ada", "Bob"]);

            assert_eq!(
                refused.err(),
                Some(Some(Unencryptable::NotAScalar)),
                "an index should take one scalar"
            );
        }
    }

    mod given_a_null {
        use super::*;

        /// Each index that derives no term for a null.
        fn each_index() -> [serde_json::Value; 4] {
            [
                json!([{ "ore": "string" }]),
                json!([{ "ope": "string" }]),
                json!([{ "ore_block": "string" }]),
                json!(["matching"]),
            ]
        }

        #[tokio::test]
        async fn derives_no_term_under_a_plaintext_that_can_be_null() {
            let cipher = cipher().await;
            for data in each_index() {
                let staged = stage(&indexes::<Option<String>>(data.clone()), None::<String>)
                    .unwrap_or_else(|refused| {
                        panic!("{data} should take a null, got: {refused:?}")
                    });

                let terms = staged
                    .output_terms(&cipher.default_keyset(), &with_paths(["name"]))
                    .await;

                assert!(
                    matches!(&terms, Ok(terms) if terms.is_empty()),
                    "{data} should derive no term for a null, got: {terms:?}"
                );
            }
        }

        #[test]
        fn is_refused_under_a_plaintext_that_is_never_null() {
            for data in each_index() {
                let refused = stage(&indexes::<String>(data.clone()), None::<String>);

                assert_eq!(
                    refused.err(),
                    Some(Some(Unencryptable::WrongType)),
                    "{data} should refuse a null"
                );
            }
        }

        /// `ciphertext().index(ore::<u32>())` states a `u32`, so it takes no
        /// null.
        #[test]
        fn is_refused_where_an_index_states_the_plaintext() {
            let stated = indexes::<crate::encrypt::Unstated>(json!([{ "ore": "uint32" }]));

            assert_eq!(
                stage(&stated, None::<u32>).err(),
                Some(Some(Unencryptable::WrongType)),
                "an order index should state a plaintext that is never null"
            );
        }
    }
}
