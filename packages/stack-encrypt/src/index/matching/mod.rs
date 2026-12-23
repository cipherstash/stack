//! The match index: match terms, the filter of the tokens of text.
//!
//! The module docs of [`index`](crate::index) say what a match index
//! reveals, and how its terms are encoded.

mod terms;
mod text;
mod tokenize;

#[cfg(feature = "dynamic")]
pub(crate) use terms::match_limit;
pub(crate) use terms::match_query;
#[cfg(feature = "dynamic")]
pub(crate) use terms::MatchOption;
#[allow(deprecated)]
pub use terms::MatchTerm;
pub use terms::{DefaultMatch, MatchConfig, MatchOptions, MatchQuery, MatchTerms, QueryTokens};
pub(crate) use text::TokenizedText;
pub(crate) use tokenize::Side;
pub use tokenize::Tokenizer;
