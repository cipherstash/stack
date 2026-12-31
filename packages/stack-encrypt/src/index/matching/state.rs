//! The state of each option of a [`MatchIndex`]: as [`matching()`] starts
//! it, or set by a method. Each method that sets an option takes the index
//! only while that option is in its first state. So a second call does not
//! compile. A call of [`under`](MatchIndex::under) after an option does not
//! compile either.
//!
//! | Option | First state | Set by its method |
//! |---|---|---|
//! | The tokenizer | [`DefaultTokenizer`] | [`WithTokenizer`] |
//! | The token filters | [`NoFilter`] | [`WithFilter`] |
//! | The Bloom filter | [`DefaultBloomFilter`] | [`WithBloomFilter`] |
//! | The number of expected tokens | [`NoExpectedTokens`] | [`WithExpectedTokens`] |
//!
//! [`matching()`]: super::matching()

#[cfg(doc)]
use super::MatchIndex;
use crate::__private::PrivateTrait;

/// The tokenizer of [`matching()`](super::matching()), 3-grams, before
/// [`with_tokenizer`](MatchIndex::with_tokenizer) sets one.
#[derive(Clone, Copy, Debug)]
pub struct DefaultTokenizer;

/// A tokenizer set by [`with_tokenizer`](MatchIndex::with_tokenizer).
#[derive(Clone, Copy, Debug)]
pub struct WithTokenizer;

/// No token filter. [`with_filter`](MatchIndex::with_filter) adds one.
#[derive(Clone, Copy, Debug)]
pub struct NoFilter;

/// One token filter or more, added by
/// [`with_filter`](MatchIndex::with_filter).
#[derive(Clone, Copy, Debug)]
pub struct WithFilter;

/// The Bloom filter of [`matching()`](super::matching()), before
/// [`with_bloom_filter`](MatchIndex::with_bloom_filter) sets one.
#[derive(Clone, Copy, Debug)]
pub struct DefaultBloomFilter;

/// A Bloom filter set by
/// [`with_bloom_filter`](MatchIndex::with_bloom_filter).
#[derive(Clone, Copy, Debug)]
pub struct WithBloomFilter;

/// No number of expected tokens.
/// [`with_expected_tokens`](MatchIndex::with_expected_tokens) sets one.
#[derive(Clone, Copy, Debug)]
pub struct NoExpectedTokens;

/// A number of expected tokens set by
/// [`with_expected_tokens`](MatchIndex::with_expected_tokens).
#[derive(Clone, Copy, Debug)]
pub struct WithExpectedTokens;

/// The state of a tokenizer that
/// [`with_tokenizer`](MatchIndex::with_tokenizer) takes: the tokenizer of
/// `matching()` alone.
///
/// The text of the trait is the compiler's message for a second call. Only
/// this crate implements this trait: its supertrait `PrivateTrait` is
/// sealed.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "the match index has a tokenizer already",
    label = "a second tokenizer",
    note = "a match index has one tokenizer: call `with_tokenizer` once"
)]
pub trait TakesATokenizer: PrivateTrait {}

impl PrivateTrait for DefaultTokenizer {}

impl TakesATokenizer for DefaultTokenizer {}

/// The state of a Bloom filter that
/// [`with_bloom_filter`](MatchIndex::with_bloom_filter) takes: the Bloom
/// filter of `matching()` alone.
///
/// The text of the trait is the compiler's message for a second call. Only
/// this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "the match index has a Bloom filter already",
    label = "a second Bloom filter",
    note = "a match index has one Bloom filter: call `with_bloom_filter` once"
)]
pub trait TakesABloomFilter: PrivateTrait {}

impl PrivateTrait for DefaultBloomFilter {}

impl TakesABloomFilter for DefaultBloomFilter {}

/// The state of a number that
/// [`with_expected_tokens`](MatchIndex::with_expected_tokens) takes: no
/// number.
///
/// The text of the trait is the compiler's message for a second call. Only
/// this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "the match index has a number of expected tokens already",
    label = "a second number of expected tokens",
    note = "a match index has one number of expected tokens: call `with_expected_tokens` once"
)]
pub trait TakesExpectedTokens: PrivateTrait {}

impl PrivateTrait for NoExpectedTokens {}

impl TakesExpectedTokens for NoExpectedTokens {}

/// The states of the four options of an index that
/// [`under`](MatchIndex::under) takes: the states of `matching()` alone.
///
/// `under` sets every option. So an option set before it would be
/// replaced. The text of the trait is the compiler's message for that
/// call. Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "`under` sets every option, and this match index has an option set",
    label = "an option is set before this call",
    note = "the options of the type would replace that option: call `under` on `matching()` alone, as `matching().under::<C>()`"
)]
pub trait NoOptionSet: PrivateTrait {}

impl PrivateTrait
    for (
        DefaultTokenizer,
        NoFilter,
        DefaultBloomFilter,
        NoExpectedTokens,
    )
{
}

impl NoOptionSet
    for (
        DefaultTokenizer,
        NoFilter,
        DefaultBloomFilter,
        NoExpectedTokens,
    )
{
}
