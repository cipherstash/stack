//! The operations are these:
//!
//! - [`ciphertext()`], [`passthrough()`], and [`sequence()`];
//! - the equality index, [`equality()`];
//! - the order indexes, [`ore()`], [`ope()`], and [`ore_block()`];
//! - the match index, [`matching()`];
//! - a JSON document, sealed as the JSON tree, [`json_tree()`].
//!
//! The query of an index, [`IndexQuery`], is an operation too: a
//! declaration's [`query`](crate::encrypt::Declaration::query) returns it.
//! So is the query of a JSON document, [`JsonTreeQuery`].
//!
//! An operation starts a declaration. A `ciphertext()`, a
//! `passthrough()`, an index, and a JSON tree each write one output.
//! A `sequence()` writes no output of its own. A `sequence()` gives each
//! element to the declaration that it is given.
//!
//! A null has no order term and no match terms. So an order index and the
//! match index write none for a null. A JSON tree writes no document for an
//! absent value at its root.
//!
//! [`record()`](crate::encrypt::record()) is an operation too. A record
//! has a module of its own, [`record`](mod@crate::encrypt::record).

mod ciphertext;
mod equality;
mod json;
mod json_query;
mod order;
mod passthrough;
mod query;
mod sequence;

pub use crate::index::matching::{
    downcase, matching, short_words, DefaultBloomFilter, DefaultTokenizer, MatchIndex,
    MatchIndexUnder, NoExpectedTokens, NoFilter, TokenFilter, WithBloomFilter, WithExpectedTokens,
    WithFilter, WithTokenizer,
};
#[doc(hidden)]
pub use crate::index::matching::{
    MatchText, NoOptionSet, TakesABloomFilter, TakesATokenizer, TakesExpectedTokens,
};
pub use ciphertext::{ciphertext, Ciphertext};
pub(crate) use ciphertext::{not_a_scalar, wrong_type};
#[cfg(feature = "dynamic")]
pub(crate) use ciphertext::{CiphertextSink, CiphertextStaged};
pub use equality::equality;
#[cfg(feature = "dynamic")]
pub(crate) use equality::EqualityStaged;
pub use json::json_tree;
#[doc(hidden)]
pub use json::{DocumentText, DocumentValue, StatedDocument};
pub use json_query::JsonTreeQuery;
#[doc(hidden)]
pub use json_query::{JsonTreeOperator, JsonTreeQueryValue, PathText, QuerySink};
pub use order::{ope, ore, ore_block, OrderIndex, OrderValue};
#[cfg(feature = "dynamic")]
pub(crate) use order::{order_value_types, OrderScheme, OrderStaged};
#[doc(hidden)]
pub use order::{OrderValueOf, QueryValueOf};
pub(crate) use passthrough::value_in_frame;
pub use passthrough::{passthrough, Passthrough};
#[cfg(feature = "dynamic")]
pub(crate) use passthrough::{stated_plaintext_of, PassthroughSink};
pub use query::IndexQuery;
pub(crate) use query::{PreparesQuery, QueryOf, QueryStaged};
#[doc(hidden)]
pub use query::{StagesQuery, TakesQuery};
pub(crate) use sequence::sequence_of;
#[cfg(feature = "dynamic")]
pub(crate) use sequence::{not_a_sequence, SequenceElements, SequenceSink};
pub use sequence::{sequence, Each, ElementDeclaration, Sequence};
