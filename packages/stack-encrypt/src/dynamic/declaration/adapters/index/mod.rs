//! The indexes of a dynamic ciphertext, as data: [`DynamicIndexes`].
//!
//! | File | What it has |
//! |---|---|
//! | `mod.rs` | One index and the list of them, how each is read and written, and the rules of the list |
//! | `order` | The Rust type of the kind of an order index, and the calls of the static order index over it |
//! | `staged` | The sink of the indexes, and the term of each |
//!
//! Each index of the data is the index of a static declaration. The data
//! chooses one when the code runs, and this module calls the code of that
//! index. It derives no term of its own.

mod order;
mod staged;

use std::fmt;

use recipher_aead::plaintext::ValueKind;
use serde::de::{Error as _, IgnoredAny, MapAccess, Visitor};
#[cfg(feature = "test-support")]
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer};
#[cfg(feature = "test-support")]
use serde::{Serialize, Serializer};

pub(in crate::dynamic::declaration) use staged::{IndexSinks, StagedIndexes};

use crate::encrypt::adapters::IndexStatedPlaintext as _;
use crate::encrypt::{
    matching, MatchIndex, StatedPlaintext, WithBloomFilter, WithExpectedTokens, WithFilter,
    WithTokenizer,
};
use crate::op::{operators_answered_by, Op};
#[cfg(feature = "test-support")]
use crate::target::IndexSpec;
use crate::target::{Equality, Ope, Ore, OreBlock};

/// The names of the indexes. Each is the name of the function that makes
/// the index in a static declaration.
const EQUALITY: &str = "equality";
const MATCHING: &str = "matching";
const ORE: &str = "ore";
const OPE: &str = "ope";
const ORE_BLOCK: &str = "ore_block";

/// One index of a dynamic ciphertext.
///
/// | The data | In a static declaration |
/// |---|---|
/// | `"equality"` | `equality()` |
/// | `"matching"` | `matching()` |
/// | `{ "matching": { "filters": ["downcase"] } }` | `matching().with_filter(downcase())` |
/// | `{ "ore": "uint32" }` | `ore::<u32>()` |
/// | `{ "ope": "string" }` | `ope::<String>()` |
/// | `{ "ore_block": "date" }` | `ore_block::<Date>()` |
///
/// An order index names its own kind, as `ore::<u32>()` does. The kind is
/// not taken from the plaintext of the ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "test-support"),
    expect(
        unreachable_pub,
        reason = "only the writer, in `IndexDeclaration::to_dynamic_index`, names it in a public trait"
    )
)]
pub enum DynamicIndex {
    /// The index of [`equality()`](crate::encrypt::equality()).
    Equality,
    /// The index of [`matching()`](crate::encrypt::matching()), with its
    /// options. The index is in the one state in which every option is
    /// set, whatever its options: the data names them when the code runs.
    Matching(MatchIndex<WithTokenizer, WithFilter, WithBloomFilter, WithExpectedTokens>),
    /// The index of [`ore()`](crate::encrypt::ore()), over a kind.
    Ore(ValueKind),
    /// The index of [`ope()`](crate::encrypt::ope()), over a kind.
    Ope(ValueKind),
    /// The index of [`ore_block()`](crate::encrypt::ore_block()), over a
    /// kind.
    OreBlock(ValueKind),
}

impl DynamicIndex {
    /// The order index of the scheme `scheme` over `kind`. `None` when
    /// `scheme` is not the scheme of an order index, or when no order index
    /// is over `kind`.
    #[cfg(feature = "test-support")]
    pub(crate) fn order(scheme: &IndexSpec, kind: ValueKind) -> Option<Self> {
        if !order::is_ordered(kind) {
            return None;
        }
        match scheme {
            IndexSpec::Ore => Some(Self::Ore(kind)),
            IndexSpec::Ope => Some(Self::Ope(kind)),
            IndexSpec::OreBlock => Some(Self::OreBlock(kind)),
            _ => None,
        }
    }

    /// The name of this index in the data.
    fn name(&self) -> &'static str {
        match self {
            Self::Equality => EQUALITY,
            Self::Matching(_) => MATCHING,
            Self::Ore(_) => ORE,
            Self::Ope(_) => OPE,
            Self::OreBlock(_) => ORE_BLOCK,
        }
    }

    /// The operators that the static index answers.
    fn operators(&self) -> Vec<Op> {
        match self {
            Self::Equality => operators_answered_by::<Equality>(),
            Self::Matching(_) => operators_answered_by::<MatchIndex>(),
            Self::Ore(kind) => order::operators::<Ore>(*kind),
            Self::Ope(kind) => order::operators::<Ope>(*kind),
            Self::OreBlock(kind) => order::operators::<OreBlock>(*kind),
        }
    }

    /// The plaintext of a static declaration of `stated` with this index
    /// added. `None` when the static index does not take `stated`.
    fn plaintext_with(&self, stated: StatedPlaintext) -> Option<StatedPlaintext> {
        match self {
            Self::Equality => Equality::plaintext_with(stated),
            Self::Matching(_) => <MatchIndex>::plaintext_with(stated),
            Self::Ore(kind) => order::plaintext_with::<Ore>(*kind, stated),
            Self::Ope(kind) => order::plaintext_with::<Ope>(*kind, stated),
            Self::OreBlock(kind) => order::plaintext_with::<OreBlock>(*kind, stated),
        }
    }
}

/// An index with nothing to state is its name. Any other index is a map of
/// its name to what it states.
#[cfg(feature = "test-support")]
impl Serialize for DynamicIndex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        fn entry<S, STATED>(serializer: S, name: &str, stated: &STATED) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
            STATED: Serialize + ?Sized,
        {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry(name, stated)?;
            map.end()
        }

        match self {
            Self::Equality => serializer.serialize_str(self.name()),
            Self::Matching(index) if *index == matching() => serializer.serialize_str(self.name()),
            Self::Matching(index) => entry(serializer, self.name(), index),
            Self::Ore(kind) | Self::Ope(kind) | Self::OreBlock(kind) => {
                entry(serializer, self.name(), kind.name())
            }
        }
    }
}

impl<'de> Deserialize<'de> for DynamicIndex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(NameOrMap)
    }
}

/// Reads an index: its name, or a map of its name to what it states.
struct NameOrMap;

impl<'de> Visitor<'de> for NameOrMap {
    type Value = DynamicIndex;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the name of an index, or a map with the name of an index as its key")
    }

    fn visit_str<E>(self, name: &str) -> Result<DynamicIndex, E>
    where
        E: serde::de::Error,
    {
        match name {
            EQUALITY => Ok(DynamicIndex::Equality),
            MATCHING => Ok(DynamicIndex::Matching(matching().into_fixed())),
            ORE | OPE | ORE_BLOCK => Err(E::custom(IndexError::NoKind(name.to_owned()))),
            _ => Err(E::custom(IndexError::NotAnIndex(name.to_owned()))),
        }
    }

    fn visit_map<A>(self, mut map: A) -> Result<DynamicIndex, A::Error>
    where
        A: MapAccess<'de>,
    {
        let Some(name) = map.next_key::<String>()? else {
            return Err(A::Error::custom(IndexError::NotOneName));
        };
        let mut kind = || order::read_kind(map.next_value()?).map_err(A::Error::custom);
        let index = match name.as_str() {
            ORE => kind().map(DynamicIndex::Ore),
            OPE => kind().map(DynamicIndex::Ope),
            ORE_BLOCK => kind().map(DynamicIndex::OreBlock),
            MATCHING => map.next_value().map(DynamicIndex::Matching),
            EQUALITY => Err(A::Error::custom(IndexError::TakesNoOption)),
            _ => Err(A::Error::custom(IndexError::NotAnIndex(name))),
        }?;
        // A second key is refused, so that no index is dropped in silence.
        match map.next_key::<IgnoredAny>()? {
            Some(_) => Err(A::Error::custom(IndexError::NotOneName)),
            None => Ok(index),
        }
    }
}

/// Why an index of a dynamic ciphertext is refused when the data is read.
///
/// The compiler refuses the last two on a static declaration, and a kind
/// that no order index takes. No message has a plaintext in it: a
/// declaration has none.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    /// The name is not the name of an index.
    #[error("`{0}` is not the name of an index")]
    NotAnIndex(String),
    /// An order index with no kind.
    #[error("the index `{0}` names the kind that it orders, such as `{{\"{0}\": \"uint32\"}}`")]
    NoKind(String),
    /// The equality index has no option.
    #[error("the index `equality` takes no option, so it is its name alone")]
    TakesNoOption,
    /// A map with no name, or with more than one.
    #[error("an index is a map with one key, the name of the index")]
    NotOneName,
    /// The name of the kind of an order index is not the name of a kind.
    #[error("`{0}` is not the name of a kind")]
    NotAKind(String),
    /// No order index is over the kind.
    #[error("an order index is not declared over `{0}`")]
    NotOrdered(ValueKind),
    /// The index does not take the plaintext of the ciphertext.
    #[error("the index `{index}` does not take the plaintext `{plaintext}`")]
    Plaintext {
        /// The name of the index.
        index: &'static str,
        /// The name of the kind of the plaintext, stated by the ciphertext
        /// or by an index before this one.
        plaintext: &'static str,
    },
    /// Two indexes answer one operator.
    #[error("the indexes `{first}` and `{second}` both answer the operator `{operator}`")]
    TwoForOneOperator {
        /// The name of the first of the two.
        first: &'static str,
        /// The name of the second of the two.
        second: &'static str,
        /// The first operator that both answer.
        operator: &'static str,
    },
}

/// One index of a list, with the plaintext of the declaration that ends
/// with it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StatedIndex {
    index: DynamicIndex,
    /// The plaintext of a static declaration with this index and each index
    /// before it.
    plaintext: StatedPlaintext,
}

/// The indexes of a dynamic ciphertext, in the order of the data.
///
/// The list follows the rules that the compiler checks on a static
/// declaration. [`with`](Self::with) checks them for each index that it
/// adds, and nothing else adds one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::dynamic::declaration) struct DynamicIndexes(Vec<StatedIndex>);

impl DynamicIndexes {
    /// The list of `indexes`, for a ciphertext of `stated`.
    ///
    /// # Errors
    ///
    /// The refusal of the first index that breaks a rule. See
    /// [`with`](Self::with).
    pub(in crate::dynamic::declaration) fn new(
        stated: StatedPlaintext,
        indexes: Vec<DynamicIndex>,
    ) -> Result<Self, IndexError> {
        indexes
            .into_iter()
            .try_fold(Self::default(), |list, index| list.with(stated, index))
    }

    /// This list with `index` at its end, for a ciphertext of `stated`.
    ///
    /// # Errors
    ///
    /// - [`IndexError::Plaintext`] when `index` does not take the plaintext
    ///   of the declaration. Where the ciphertext states none, an order
    ///   index or a match index before `index` states it.
    /// - [`IndexError::TwoForOneOperator`] when an index before `index`
    ///   answers an operator that `index` answers.
    pub(in crate::dynamic::declaration) fn with(
        mut self,
        stated: StatedPlaintext,
        index: DynamicIndex,
    ) -> Result<Self, IndexError> {
        let before = self.0.last().map_or(stated, |last| last.plaintext);
        let plaintext = index
            .plaintext_with(before)
            .ok_or_else(|| IndexError::Plaintext {
                index: index.name(),
                plaintext: before.kind().map_or("unstated", ValueKind::name),
            })?;
        let operators = index.operators();
        let twice = self.0.iter().find_map(|earlier| {
            earlier
                .index
                .operators()
                .into_iter()
                .find(|operator| operators.contains(operator))
                .map(|operator| (earlier.index.name(), operator))
        });
        if let Some((first, operator)) = twice {
            return Err(IndexError::TwoForOneOperator {
                first,
                second: index.name(),
                operator: operator.name(),
            });
        }
        self.0.push(StatedIndex { index, plaintext });
        Ok(self)
    }

    /// Whether the list has no index.
    #[cfg(feature = "test-support")]
    pub(in crate::dynamic::declaration) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The sink of every index of the list.
    pub(in crate::dynamic::declaration) fn sinks(&self) -> IndexSinks<'_> {
        IndexSinks::of(&self.0)
    }
}

/// The list of the indexes, each as it is read.
#[cfg(feature = "test-support")]
impl Serialize for DynamicIndexes {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_seq(self.0.iter().map(|stated| &stated.index))
    }
}

#[cfg(test)]
mod tests;
